#!/usr/bin/env python3
"""Round-4 adversarial tests: chained UNWIND_INFO + nested __finally SEH, cross-engine MDL RO protection, user-mode KUSD alias, one-shot KeCancelTimer, 16-bit RDRAND/GS:CRC32, and multi-thread GDB RSP."""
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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRound4Adversarial(KevlarTestBase):
    def test_chained_unwind_info_finally_nested_seh_in_finally_and_int2c(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # Function 1: Primary DriverEntry (entry_begin .. entry_end)
            a.label("entry_begin")
            a.push_reg(RBX)
            a.sub_rsp(0x30)  # push rbx (8) + 0x30 = 0x38 -> 16-byte aligned RSP
            a.label("entry_prolog_end")

            # Save parent body RSP and frame sentinel [RSP+0x20] = 0x55AA77BB
            a.emit(b"\x48\x89\xE0")  # mov rax, rsp
            a.mov_rva64_rax(0x3000)  # ExpectedParentRsp
            a.mov_reg_imm64(RAX, 0x55AA77BB)
            a.emit(b"\x48\x89\x44\x24\x20")  # mov [rsp+0x20], rax
            a.mov_reg_imm64(RBX, 0x13572468CAFEBABE)

            # Jump into cold split block (separate RUNTIME_FUNCTION with UNW_FLAG_CHAININFO -> entry_begin)
            a.jmp_label("cold_split_begin")

            a.label("except_chained")
            # Verify:
            # 1) chained_finally + its nested __try/__except completed ([.data+0x3008] == 0xABCDEF01)
            a.mov_rax_rva64(0x3008)
            a.mov_reg_imm64(RCX, 0xABCDEF01)
            a.cmp_rax_reg(RCX)
            a.jz("chk_rsp")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("entry_epilog")

            # 2) RSP must equal parent body RSP ([.data+0x3000]), NOT shifted by cold_split's 0x28 alloc!
            a.label("chk_rsp")
            a.emit(b"\x48\x89\xE0")  # mov rax, rsp
            a.mov_reg_imm64(RCX, 0)
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3000 - (a.rva + 7)))  # mov rcx, [0x3000]
            a.cmp_rax_reg(RCX)
            a.jz("chk_rbx")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("entry_epilog")

            # 3) RBX must be unwound from cold_split's push rbx back to 0x13572468CAFEBABE!
            a.label("chk_rbx")
            a.mov_reg_imm64(RAX, 0x13572468CAFEBABE)
            a.cmp_rax_reg(RBX)
            a.jz("test_int2c")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("entry_epilog")

            # Part B: __int2c() (CD 2C) as the very last instruction of a __try scope!
            a.label("test_int2c")
            a.label("try_int2c_begin")
            a.emit(b"\xCD\x2C")  # INT 2Ch right at the end of __try!
            a.label("try_int2c_end")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("entry_epilog")

            a.label("except_int2c")
            a.mov_rax_rva64(0x3010)
            a.cmp_eax_imm32(1)
            a.jz("all_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("entry_epilog")

            a.label("all_ok")
            a.xor_reg_reg(RAX)
            a.label("entry_epilog")
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()
            a.label("entry_end")

            # Function 2: chained_finally(BOOLEAN Abnormal [CL], PVOID EstablisherFrame [RDX])
            # Also contains its OWN nested __try / __except(nested_filter)!
            a.label("finally_begin")
            a.sub_rsp(0x28)
            a.label("finally_prolog_end")
            a.emit(b"\x80\xF9\x01")  # cmp cl, 1
            a.jnz("finally_ret")
            # EstablisherFrame (RDX) must equal ExpectedParentRsp ([.data+0x3000]) and [RDX+0x20] == 0x55AA77BB
            a.mov_rax_rva64(0x3000)
            a.cmp_rax_reg(RDX)
            a.jnz("finally_ret")
            a.emit(b"\x81\x7A\x20\xBB\x77\xAA\x55")  # cmp dword ptr [rdx+0x20], 0x55AA77BB
            a.jnz("finally_ret")

            # Nested __try/__except inside __finally!
            a.label("fin_inner_try_begin")
            a.mov_reg_imm64(RAX, 0x1900)
            a.emit(b"\xC7\x00\x01\x00\x00\x00")  # write fault at unmapped low 0x1900
            a.jmp_label("finally_ret")
            a.label("fin_inner_try_end")

            a.label("fin_inner_except")
            a.mov_rax_rva64(0x3018)
            a.cmp_eax_imm32(1)
            a.jnz("finally_ret")
            a.mov_reg_imm64(RAX, 0xABCDEF01)
            a.mov_rva64_rax(0x3008)

            a.label("finally_ret")
            a.add_rsp(0x28)
            a.ret()
            a.label("finally_end")

            # Function 3: cold_split (UNW_FLAG_CHAININFO -> entry_begin..entry_end)
            a.label("cold_split_begin")
            a.push_reg(RBX)  # off 1: PUSH_NONVOL RBX (0x30)
            a.sub_rsp(0x20)  # off 5: ALLOC_SMALL 0x20 (0x32)
            a.label("cold_split_prolog_end")
            a.mov_reg_imm64(RBX, 0xBAD0BAD0BAD0BAD0)  # clobber RBX after saving on stack
            a.label("cold_fault_begin")
            a.mov_reg_imm64(RAX, 0x1800)
            a.emit(b"\xC7\x00\x01\x00\x00\x00")  # fault inside cold split block!
            a.label("cold_fault_end")
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.jmp_label("entry_epilog")
            a.label("cold_split_end")

            # Filter for nested exception inside __finally
            a.label("nested_filter")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3018)
            a.ret()

            # Filter for INT 2Ch: verify ExceptionCode == STATUS_ASSERTION_FAILURE (0xC0000420)
            a.label("filter_int2c")
            a.emit(b"\x48\x8B\x01")  # mov rax, [rcx] (EXCEPTION_RECORD*)
            a.emit(b"\x81\x38\x20\x04\x00\xC0")  # cmp dword ptr [rax], 0xC0000420
            a.jnz("filter_int2c_bad")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3010)
            a.ret()
            a.label("filter_int2c_bad")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            # 1) entry UNWIND_INFO: Version=1, Flags=EHANDLER|UHANDLER (0x19), 2 codes:
            #    [0] off=5, ALLOC_SMALL 0x30 ((5*8+8)=0x30 -> info=5 -> 0x52)
            #    [1] off=1, PUSH_NONVOL RBX (reg=3 -> 0x30)
            p_entry = a.labels["entry_prolog_end"] - a.labels["entry_begin"]
            unw_entry = bytearray()
            unw_entry += struct.pack("<BBBBBBBB", 0x19, p_entry, 2, 0, p_entry, 0x52, 1, 0x30)
            unw_entry += struct.pack("<II", a.labels["csh_thunk"], 3)
            unw_entry += struct.pack("<IIII", a.labels["cold_fault_begin"], a.labels["cold_fault_end"], a.labels["finally_begin"], 0)
            unw_entry += struct.pack("<IIII", a.labels["cold_fault_begin"], a.labels["cold_fault_end"], 1, a.labels["except_chained"])
            unw_entry += struct.pack("<IIII", a.labels["try_int2c_begin"], a.labels["try_int2c_end"], a.labels["filter_int2c"], a.labels["except_int2c"])

            # 2) finally UNWIND_INFO: Version=1, Flags=EHANDLER (0x09), 1 code (ALLOC_SMALL 0x28 -> info=4 -> 0x42)
            unw_fin_rva = unw_rva + len(unw_entry)
            p_fin = a.labels["finally_prolog_end"] - a.labels["finally_begin"]
            unw_fin = bytearray()
            unw_fin += struct.pack("<BBBBBBH", 0x09, p_fin, 1, 0, p_fin, 0x42, 0)
            unw_fin += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw_fin += struct.pack("<IIII", a.labels["fin_inner_try_begin"], a.labels["fin_inner_try_end"], a.labels["nested_filter"], a.labels["fin_inner_except"])

            # 3) cold_split UNWIND_INFO: Version=1, Flags=CHAININFO (0x21), 2 codes:
            #    [0] off=5, ALLOC_SMALL 0x20 ((3*8+8)=0x20 -> info=3 -> 0x32)
            #    [1] off=1, PUSH_NONVOL RBX (0x30)
            #    Followed by chained RUNTIME_FUNCTION pointing to entry_begin..entry_end!
            unw_cold_rva = unw_fin_rva + len(unw_fin)
            p_cold = a.labels["cold_split_prolog_end"] - a.labels["cold_split_begin"]
            unw_cold = bytearray()
            unw_cold += struct.pack("<BBBBBBBB", 0x21, p_cold, 2, 0, p_cold, 0x32, 1, 0x30)
            unw_cold += struct.pack("<III", a.labels["entry_begin"], a.labels["entry_end"], unw_rva)

            pdata_entries = sorted(
                [
                    (a.labels["entry_begin"], a.labels["entry_end"], unw_rva),
                    (a.labels["finally_begin"], a.labels["finally_end"], unw_fin_rva),
                    (a.labels["cold_split_begin"], a.labels["cold_split_end"], unw_cold_rva),
                ],
                key=lambda item: item[0],
            )
            return bytes(unw_entry + unw_fin + unw_cold), pdata_entries

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 3, json.dumps(summary, indent=2))

    def test_cross_engine_mdl_page_readonly_enforced_on_running_worker(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "IoAllocateMdl",
            "IoFreeMdl",
            "MmBuildMdlForNonPagedPool",
            "MmProtectMdlSystemAddress",
            "PsCreateSystemThread",
            "ZwWaitForSingleObject",
            "ZwClose",
            "PsTerminateSystemThread",
            "__C_specific_handler",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # DriverEntry (entry_begin .. entry_end)
            a.label("entry_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x50)
            a.label("entry_prolog_end")

            # Allocate 0x1000 non-paged pool -> R12 = SharedVa
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x3452564B)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "entry_epilog")
            a.mov_reg_reg(R12, RAX)
            a.mov_rva64_rax(0x3000)  # SharedVa

            # Build MDL -> R13 = Mdl
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(2, "entry_epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            # Spawn worker thread BEFORE calling MmProtectMdlSystemAddress!
            a.lea_reg_rva(RCX, 0x3008)  # ThreadHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "worker_begin")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R12)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(3, "entry_epilog")

            # Spin until worker has already mapped SharedVa as RW and written 0x9988776655443322 ([0x3010] == 1)
            a.label("wait_worker_mapped")
            a.mov_rax_rva64(0x3010)
            a.test_rax_rax()
            a.jnz("protect_now")
            a.emit(b"\xF3\x90")  # pause
            a.jmp_label("wait_worker_mapped")

            # Protect MDL PAGE_READONLY (0x02) on Thread 0 -> must propagate to already-running Worker engine!
            a.label("protect_now")
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x02)  # PAGE_READONLY
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.fail_if_nonzero_eax(4, "entry_epilog")

            # Signal worker to attempt write to SharedVa ([0x3018] = 1)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3018)

            # Wait for worker completion
            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Verify worker caught STATUS_ACCESS_VIOLATION (AccessType == 1) ([0x3020] == 0xCAFE0001)
            a.mov_rax_rva64(0x3020)
            a.mov_reg_imm64(RCX, 0xCAFE0001)
            a.cmp_rax_reg(RCX)
            a.jz("chk_mem_intact")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("cleanup")

            # Verify SharedVa still holds 0x9988776655443322 (worker write did NOT overwrite RO page!)
            a.label("chk_mem_intact")
            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12]
            a.mov_reg_imm64(RCX, 0x9988776655443322)
            a.cmp_rax_reg(RCX)
            a.jz("ok_done")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("cleanup")

            a.label("ok_done")
            a.xor_reg_reg(RBX)
            a.jmp_label("do_free")

            a.label("cleanup")
            a.mov_reg_reg(RBX, RAX)
            a.label("do_free")
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x04)  # PAGE_READWRITE
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x3452564B)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.mov_reg_reg(RAX, RBX)

            a.label("entry_epilog")
            a.add_rsp(0x50)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("entry_end")

            # Worker function: maps SharedVa RW first, then tries to write after Thread 0 marks it RO
            a.label("worker_begin")
            a.push_reg(R12)
            a.sub_rsp(0x20)
            a.label("worker_prolog_end")
            a.mov_reg_reg(R12, RCX)  # SharedVa

            # Pre-touch SharedVa RW so worker engine's TLB/FlatView maps it UC_PROT_ALL initially
            a.mov_reg_imm64(RAX, 0x9988776655443322)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3010)

            a.label("worker_wait_ro")
            a.mov_rax_rva64(0x3018)
            a.test_rax_rax()
            a.jnz("worker_try_write_begin")
            a.emit(b"\xF3\x90")
            a.jmp_label("worker_wait_ro")

            a.label("worker_try_write_begin")
            a.mov_reg_imm64(RAX, 0xDEADDEADDEADDEAD)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax -> MUST fault with WRITE_PROT!
            a.label("worker_try_write_end")
            a.mov_reg_imm64(RAX, 0xBAD00001)
            a.mov_rva64_rax(0x3020)

            a.label("worker_except")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x20)
            a.pop_reg(R12)
            a.ret()
            a.label("worker_end")

            # Worker SEH filter: verify STATUS_ACCESS_VIOLATION (0xC0000005), AccessType == 1, FaultAddr == SharedVa
            a.label("worker_filter")
            a.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
            a.emit(b"\x81\x38\x05\x00\x00\xC0")
            a.jnz("wf_bad")
            a.emit(b"\x48\x83\x78\x20\x01")  # AccessType == 1 (Write)
            a.jnz("wf_bad")
            a.mov_reg_imm64(RDX, 0)
            a.emit(b"\x48\x8B\x15" + struct.pack("<i", 0x3000 - (a.rva + 7)))  # mov rdx, [SharedVa]
            a.emit(b"\x48\x39\x50\x28")  # cmp [rax+0x28], rdx
            a.jnz("wf_bad")
            a.mov_reg_imm64(RAX, 0xCAFE0001)
            a.mov_rva64_rax(0x3020)
            a.mov_reg_imm64(RAX, 1)
            a.ret()
            a.label("wf_bad")
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            p_w = a.labels["worker_prolog_end"] - a.labels["worker_begin"]
            unw_w = bytearray()
            unw_w += struct.pack("<BBBBBBBB", 0x09, p_w, 2, 0, p_w, 0x32, 2, 0xC0)
            unw_w += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw_w += struct.pack("<IIII", a.labels["worker_try_write_begin"], a.labels["worker_try_write_end"], a.labels["worker_filter"], a.labels["worker_except"])
            return bytes(unw_w), [(a.labels["worker_begin"], a.labels["worker_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertGreaterEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))

    def test_usermode_kusd_alias_oneshot_timer_cancel_rdrand16_and_gs_crc32(self) -> None:
        imports = [
            "KeInitializeTimer",
            "KeSetTimer",
            "KeCancelTimer",
            "KeWaitForSingleObject",
            "__C_specific_handler",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.label("fn_prolog_end")

            # 1) User-mode 0x7FFE0000 and kernel 0xFFFFF78000000000 KUSER_SHARED_DATA must match!
            a.mov_reg_imm64(RBX, 0x000000007FFE0000)
            a.mov_reg_imm64(R12, 0xFFFFF78000000000)
            # Check NtMajorVersion (+0x26C == 10) and Cookie (+0x330) identical across both aliases
            a.emit(b"\x8B\x83\x6C\x02\x00\x00")  # mov eax, [rbx+0x26C]
            a.cmp_eax_imm32(10)
            a.jz("kusd_ver_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("kusd_ver_ok")
            a.emit(b"\x8B\x83\x30\x03\x00\x00")  # mov eax, [rbx+0x330]
            a.emit(b"\x41\x3B\x84\x24\x30\x03\x00\x00")  # cmp eax, [r12+0x330]
            a.jz("kusd_cookie_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("kusd_cookie_ok")

            # Writing to 0x7FFE0000 must raise STATUS_ACCESS_VIOLATION (read-only alias)!
            a.label("try_kusd_ro_begin")
            a.emit(b"\xC7\x03\x01\x00\x00\x00")  # mov dword ptr [rbx], 1
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("try_kusd_ro_end")

            a.label("except_kusd_ro")
            # 2) One-shot KeSetTimer -> wait until expired -> KeCancelTimer MUST return FALSE (0)!
            a.lea_reg_rva(RCX, 0x3100)  # _KTIMER (64 bytes)
            a.call_iat(iat["KeInitializeTimer"])

            # First verify canceling an active long timer BEFORE expiry returns TRUE (1)
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, (-40000000) & 0xFFFFFFFFFFFFFFFF)  # 4s relative
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetTimer"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeCancelTimer"])
            a.test_al_al()
            a.jnz("cancel_active_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("cancel_active_ok")

            # Now set a 10ms one-shot timer WITH a dummy DPC routine so timer thread runs, wait on timer, then KeCancelTimer -> FALSE!
            # Wait: even without DPC (DueTime = -100000 = 10ms), timer thread runs for 10ms and signals timer!
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, (-100000) & 0xFFFFFFFFFFFFFFFF)  # 10ms relative
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetTimer"])

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeCancelTimer"])
            a.test_al_al()
            a.jz("cancel_expired_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("cancel_expired_ok")

            # 3) 16-bit RDRAND AX (66 0F C7 F0) and RDSEED AX (66 0F C7 F8) must preserve upper 48 bits of RAX!
            a.mov_reg_imm64(RAX, 0xFEDCBA9876540000)
            a.emit(b"\x66\x0F\xC7\xF0")  # rdrand ax
            a.jb("rdrand_cf_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("rdrand_cf_ok")
            a.emit(b"\x48\xC1\xE8\x10")  # shr rax, 16
            a.mov_reg_imm64(RCX, 0x0000FEDCBA987654)
            a.cmp_rax_reg(RCX)
            a.jz("rdrand16_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("rdrand16_ok")

            a.mov_reg_imm64(RAX, 0x13579BDF24680000)
            a.emit(b"\x66\x0F\xC7\xF8")  # rdseed ax
            a.emit(b"\x48\xC1\xE8\x10")  # shr rax, 16
            a.mov_reg_imm64(RCX, 0x000013579BDF2468)
            a.cmp_rax_reg(RCX)
            a.jz("rdseed16_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("rdseed16_ok")

            # 4) Emulated CRC32 with GS: segment override (gs:[0x18] == KPCR.Self) must use GS_BASE!
            a.xor_reg_reg(RAX)
            a.emit(b"\x65\x48\x0F\x38\xF1\x04\x25\x18\x00\x00\x00")  # crc32 rax, qword ptr gs:[0x18]
            a.emit(b"\x65\x48\x8B\x0C\x25\x18\x00\x00\x00")  # mov rcx, qword ptr gs:[0x18]
            a.xor_reg_reg(RDX)
            a.emit(b"\x48\x0F\x38\xF1\xD1")  # crc32 rdx, rcx
            a.cmp_rax_reg(RDX)
            a.jz("gs_crc_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("gs_crc_ok")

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
            p = a.labels["fn_prolog_end"] - a.labels["fn_begin"]
            unw = bytearray()
            unw += struct.pack("<BBBBBBBBBB", 0x09, p, 3, 0, p, 0x62, 3, 0xC0, 1, 0x30)
            unw += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw += struct.pack("<IIII", a.labels["try_kusd_ro_begin"], a.labels["try_kusd_ro_end"], 1, a.labels["except_kusd_ro"])
            return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))

    def test_gdb_iat_sentinel_breakpoint_allstop_vcont_scheduler_lock_and_hook_pause_clock(self) -> None:
        imports = [
            "KeGetCurrentIrql",
            "KeQueryPerformanceCounter",
            "PsCreateSystemThread",
            "ZwWaitForSingleObject",
            "ZwClose",
            "PsTerminateSystemThread",
        ]
        info: dict[str, int] = {}

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            info["iat_irql"] = iat["KeGetCurrentIrql"]
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            # 1) Call KeGetCurrentIrql via IAT sentinel (GDB will set Z0 directly on the sentinel VA!)
            a.call_iat(iat["KeGetCurrentIrql"])
            info["after_irql_call"] = a.rva
            a.test_al_al()
            a.jz("irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("irql_ok")

            # 2) Spawn worker thread, measure QPC before and after ZwWaitForSingleObject while GDB pauses worker for 0.55s!
            a.lea_reg_rva(RCX, 0x3020)  # QPC freq
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.mov_reg_reg(R12, RAX)

            a.lea_reg_rva(RCX, 0x3010)  # ThreadHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "worker_entry")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Read QPC after worker finishes & after 1000 NOPs -> delta must be > 0 (not frozen!) and < 0.25s * Freq!
            a.mov_reg_imm64(RCX, 2000)
            a.label("post_spin")
            a.emit(b"\x48\xFF\xC9")  # dec rcx
            a.jnz("post_spin")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryPerformanceCounter"])
            a.emit(b"\x4C\x29\xE0")  # sub rax, r12
            a.test_rax_rax()
            a.jnz("qpc_not_frozen")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("qpc_not_frozen")
            a.mov_reg_reg(RBX, RAX)
            a.mov_rax_rva64(0x3020)  # Freq
            a.emit(b"\x48\xC1\xE8\x02")  # Freq / 4 (0.25s ceiling; pause was 0.55s!)
            a.cmp_rax_reg(RBX)  # Freq/4 > DeltaQpc
            a.ja("qpc_pause_excluded")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("qpc_pause_excluded")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker thread: executes two distinct instructions at worker_bp so vCont;s:<wtid> can verify single-step!
            a.label("worker_entry")
            a.sub_rsp(0x28)
            info["worker_bp"] = a.rva
            a.mov_reg_imm64(RAX, 0x77)  # 10-byte mov rax, 0x77
            info["worker_after_step"] = a.rva
            a.mov_rva64_rax(0x3000)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            gdb_port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_path = tdir / "synth_gdb_r4.sys"
            drv_path.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir(exist_ok=True)
            summary_path = tdir / "summary.json"
            log_file = (tdir / "gdb_r4.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_path),
                    "--offline",
                    "--max-seconds",
                    "25",
                    "--gdb",
                    str(gdb_port),
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(summary_path),
                ],
                cwd=str(tdir),
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                connected = False
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", gdb_port))
                        connected = True
                        break
                    except OSError:
                        time.sleep(0.1)
                self.assertTrue(connected, "Timed out connecting to KEVLAR --gdb RSP server")

                with sock:
                    sock.sendall(_rsp_pack("qSupported:multiprocess+;xmlRegisters=i386"))
                    _ = _rsp_recv_packet(sock)

                    sock.sendall(_rsp_pack("p10"))
                    drv_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0] - 0x1000

                    # 1) Read IAT slot for KeGetCurrentIrql -> put breakpoint directly on the sentinel VA!
                    iat_va = drv_base + info["iat_irql"]
                    sock.sendall(_rsp_pack(f"m{iat_va:x},8"))
                    sentinel_va = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertGreaterEqual(sentinel_va, 0xFFFF800000000000)

                    sock.sendall(_rsp_pack(f"Z0,{sentinel_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    stop_sent = _rsp_recv_packet(sock)
                    self.assertTrue(stop_sent.startswith("T05"), stop_sent)

                    # Top of stack [RSP] must be drv_base + after_irql_call (proving hook stopped BEFORE sentinel executed!)
                    sock.sendall(_rsp_pack("p7"))  # RSP
                    rsp_at_sent = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    sock.sendall(_rsp_pack(f"m{rsp_at_sent:x},8"))
                    ret_on_stack = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(ret_on_stack, drv_base + info["after_irql_call"])

                    # Remove sentinel BP and single-step ('s') -> must execute sentinel ONCE and land at after_irql_call!
                    sock.sendall(_rsp_pack(f"z0,{sentinel_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("s"))
                    stop_after_sent = _rsp_recv_packet(sock)
                    self.assertTrue(stop_after_sent.startswith("T05"), stop_after_sent)
                    sock.sendall(_rsp_pack("p10"))
                    rip_after_sent = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_after_sent, drv_base + info["after_irql_call"])

                    # 2) Breakpoint on worker_bp while Thread 1 waits inside ZwWaitForSingleObject hook!
                    worker_bp_va = drv_base + info["worker_bp"]
                    sock.sendall(_rsp_pack(f"Z0,{worker_bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack("c"))
                    stop_w = _rsp_recv_packet(sock)
                    self.assertTrue(stop_w.startswith("T05"), stop_w)
                    # Extract worker GDB tid from "T05thread:<hex>;"
                    wtid_hex = stop_w.split("thread:")[1].split(";")[0]
                    self.assertNotEqual(wtid_hex, "1")

                    # Pause 0.55s while Thread 1 is inside OnSentinelExec (ZwWaitForSingleObject)
                    time.sleep(0.55)

                    # Remove worker_bp and send scheduler-locked vCont;s:<wtid> (step ONLY worker thread!)
                    sock.sendall(_rsp_pack(f"z0,{worker_bp_va:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")
                    sock.sendall(_rsp_pack(f"vCont;s:{wtid_hex}"))
                    stop_w_step = _rsp_recv_packet(sock)
                    self.assertIn(f"thread:{wtid_hex};", stop_w_step)
                    sock.sendall(_rsp_pack("p10"))
                    rip_w_step = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_w_step, drv_base + info["worker_after_step"])

                    # Resume all threads via multi-clause vCont;c
                    sock.sendall(_rsp_pack("vCont;c"))
                    exit_pkt = _rsp_recv_packet(sock)
                    self.assertEqual(exit_pkt, "W00")

                rc = proc.wait(timeout=15)
                log_file.close()
                self.assertEqual(rc, 0, (tdir / "gdb_r4.log").read_text(encoding="utf-8", errors="replace"))
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            finally:
                if not log_file.closed:
                    log_file.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
