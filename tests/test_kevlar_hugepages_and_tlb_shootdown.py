#!/usr/bin/env python3
"""Unit tests for KEVLAR multi-layer WDM device stacks, IRP builders, shutdown notifications, IOCTL access checks, 1 GB huge pages, and worker TLB shootdowns."""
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


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _rsp_pack(payload: str) -> bytes:
    raw = payload.encode("ascii")
    csum = sum(raw) & 0xFF
    return b"$" + raw + f"#{csum:02x}".encode("ascii")


def _rsp_recv_packet(sock: socket.socket) -> str:
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF waiting for '$'")
        if ch == b"$":
            break
    body = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF inside RSP packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarHugePagesAndTlbShootdown(KevlarTestBase):
    def test_1gb_pdpte_ps_huge_page_pdpte_swap_invpcid_and_gdb_va2pa(self) -> None:
        """Verify CPUID PDPE1GB, 1 GB PDPTE.PS=1 self-ref write-through, GDB monitor va2pa 1 GB decode, reserved-bit #PF, and PS=0 PDPTE swap without MOV CR3."""
        imports = [
            "__C_specific_handler",
            "MmPpeBase",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmGetPhysicalAddress",
            "DbgBreakPoint",
        ]

        rvas: dict[str, int] = {}
        data_init = bytearray(0x200)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)
            a.label("prolog_end")

            # 1) Check CPUID(0x80000001).EDX bit 26 (PDPE1GB)
            a.mov_reg_imm64(RAX, 0x80000001)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")  # cpuid
            a.emit(b"\x0F\xBA\xE2\x1A")  # bt edx, 26
            a.jb("pdpe1gb_ok")
            a.mov_reg_imm64(RAX, 0xC0000F41)
            a.jmp_label("epilog")
            a.label("pdpe1gb_ok")

            # 2) Install 1 GB Huge Page (PDPTE.PS = 1) at VA 0x0000004000000000 (1GB chunk idx = 256 -> MmPpeBase + 256*8)
            # Backed by physical base 0x100000000 (4 GB, 1 GB aligned!), flags = P|RW|US|A|D|PS = 0xE7
            a.mov_rax_rva64(iat["MmPpeBase"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R12, RAX)  # R12 = MmPpeBase (0xFFFFF6FB7DA00000)

            a.mov_reg_imm64(R13, 0x0000004000000000)  # Target 1 GB VA
            a.mov_reg_imm64(RAX, 0x00000001000000E7)
            a.emit(b"\x49\x89\x84\x24\x00\x08\x00\x00")  # mov [r12 + 0x800], rax

            # Write magic values across +0x0, +0x205120, and +0x3FFFE008 inside the 1 GB huge page!
            a.mov_reg_imm64(RAX, 0x1122334455667788)
            a.emit(b"\x49\x89\x45\x00")  # [r13 + 0]
            a.mov_reg_imm64(RCX, 0x0000004000205120)
            a.mov_reg_imm64(RAX, 0xCAFEBABEDEADBEEF)
            a.emit(b"\x48\x89\x01")
            a.mov_reg_imm64(RCX, 0x000000403FFFE008)
            a.mov_reg_imm64(RAX, 0x8877665544332211)
            a.emit(b"\x48\x89\x01")

            # Verify physical coherence via MmMapIoSpace(0x100205000, 0x1000, MmCached=1)
            a.mov_reg_imm64(RCX, 0x0000000100205000)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(0x42, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.emit(b"\x49\x8B\x86\x20\x01\x00\x00")  # mov rax, [r14 + 0x120]
            a.mov_reg_imm64(RCX, 0xCAFEBABEDEADBEEF)
            a.cmp_rax_reg(RCX)
            a.jz("huge_phys_coherent")
            a.mov_reg_imm64(RAX, 0xC0000F43)
            a.jmp_label("epilog")
            a.label("huge_phys_coherent")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x1000)
            a.call_iat(iat["MmUnmapIoSpace"])

            # Trap into GDB so test verifies 'monitor va2pa 0x4000205120' reports [1GB Huge Page PDPTE.PS=1]!
            a.call_iat(iat["DbgBreakPoint"])
            a.label("after_gdb_break")

            # 3) Write reserved bit 13 (0x2000) into 1 GB PDPTE + INVPCID type 0 -> MUST raise #PF caught by SEH!
            a.mov_reg_imm64(RAX, 0x00000001000020E7)
            a.emit(b"\x49\x89\x84\x24\x00\x08\x00\x00")
            # INVPCID descriptor at [rsp+0x30]: PCID=0, VA=0x4000000000
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, R13)
            a.xor_reg_reg(RAX)
            a.emit(b"\x66\x0F\x38\x82\x44\x24\x30")  # invpcid rax, [rsp+0x30]

            a.label("try_rsvd_begin")
            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [r13] -> #PF due to reserved bit 13!
            a.label("try_rsvd_end")
            a.mov_reg_imm64(RAX, 0xC0000F44)
            a.jmp_label("epilog")

            a.label("rsvd_pf_caught")

            # 4) Intermediate PDPTE (PS = 0) directory-pointer swap WITHOUT MOV CR3!
            # Allocate 3 contiguous 4KB physical pages: Page0 = custom PD, Page1 = custom PT, Page2 = target data page
            a.mov_reg_imm64(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(0x45, "epilog")
            a.mov_reg_reg(R14, RAX)  # R14 = base VA of 3 pages

            # Zero 3 pages
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x3000 // 8)
            a.xor_reg_reg(RAX)
            a.label("zero_loop")
            a.emit(b"\x48\x89\x01")
            a.emit(b"\x48\x83\xC1\x08")
            a.emit(b"\x48\xFF\xCA")
            a.jnz("zero_loop")

            # Write 0x5566778899AABBCC into Page2 (+0x2000)
            a.mov_reg_imm64(RAX, 0x5566778899AABBCC)
            a.emit(b"\x49\x89\x86\x00\x20\x00\x00")

            # Get physical address of Page0 (PD), Page1 (+0x1000 = PT), Page2 (+0x2000 = Data)
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(R15, RAX)  # R15 = PdPa

            # PT[0] (at R14+0x1000) = (PdPa + 0x2000) | 0x67
            a.mov_reg_reg(RAX, R15)
            a.emit(b"\x48\x05\x67\x20\x00\x00")  # add rax, 0x2067
            a.emit(b"\x49\x89\x86\x00\x10\x00\x00")

            # PD[0] (at R14+0x0000) = (PdPa + 0x1000) | 0x67
            a.mov_reg_reg(RAX, R15)
            a.emit(b"\x48\x05\x67\x10\x00\x00")  # add rax, 0x1067
            a.emit(b"\x49\x89\x06")

            # Write PDPTE (PS = 0!) = PdPa | 0x67 into [MmPpeBase + 0x800] WITHOUT executing MOV CR3!
            a.mov_reg_reg(RAX, R15)
            a.emit(b"\x48\x83\xC8\x67")
            a.emit(b"\x49\x89\x84\x24\x00\x08\x00\x00")

            # Read [0x0000004000000000] -> MUST immediately resolve through the swapped PD -> PT -> Page2!
            a.emit(b"\x49\x8B\x45\x00")
            a.mov_reg_imm64(RCX, 0x5566778899AABBCC)
            a.cmp_rax_reg(RCX)
            a.jz("pdpte_swap_ok")
            a.mov_reg_imm64(RAX, 0xC0000F46)
            a.jmp_label("epilog")
            a.label("pdpte_swap_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unw_base_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            # UNWIND_INFO: Version=1, Flags=UNW_FLAG_EHANDLER (1), PrologSize, CountOfCodes=6 (sub rsp 0x50 + 5 pushes)
            codes = struct.pack(
                "<BBBBBBBBBBBB",
                prolog_size, 0x92,  # UWOP_ALLOC_SMALL (9*8 + 8 = 0x50)
                10, 0xF0,
                8, 0xE0,
                6, 0xD0,
                4, 0xC0,
                1, 0x30,
            )
            handler_rva = iat["__C_specific_handler"]
            # Actually point handler to a 3-byte stub inside .text? Wait: __C_specific_handler in KEVLAR dispatches scope table directly!
            # Scope table: Count=1, BeginAddress, EndAddress, HandlerAddress=1 (EXCEPTION_EXECUTE_HANDLER), JumpTarget
            scope = struct.pack(
                "<IIIII",
                1,
                a.labels["try_rsvd_begin"],
                a.labels["try_rsvd_end"],
                1,
                a.labels["rsvd_pf_caught"],
            )
            # Emit a tiny thunk to __C_specific_handler? Remember KEVLAR resolves __C_specific_handler from handler RVA jmp [iat]!
            return b"", []

        # Add a 6-byte jmp [__C_specific_handler] thunk at end of .text so .pdata ExceptionHandler RVA resolves cleanly
        def wrap_code(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code(a, iat)
            a.label("cspec_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            rvas["after_gdb_break"] = a.labels["after_gdb_break"]
            return ep

        def wrap_unwind(a: Asm64, iat: dict[str, int], unw_base_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            hdr = struct.pack("<BBBB", 0x09, prolog_size, 6, 0)  # Version=1 | UNW_FLAG_EHANDLER(1<<3)
            codes = struct.pack(
                "<BBBBBBBBBBBB",
                prolog_size, 0x92,
                9, 0xF0,
                7, 0xE0,
                5, 0xD0,
                3, 0xC0,
                1, 0x30,
            )
            unw = hdr + codes + struct.pack("<I", a.labels["cspec_thunk"]) + struct.pack(
                "<IIIII",
                1,
                a.labels["try_rsvd_begin"],
                a.labels["try_rsvd_end"],
                1,
                a.labels["rsvd_pf_caught"],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unw_base_rva)]

        sys_bytes = build_synthetic_sys(imports, wrap_code, data_blob=bytes(data_init), unwind_builder=wrap_unwind)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_path = tdir / "synth_huge1gb.sys"
            drv_path.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir()
            sum_path = tdir / "summary.json"
            log_f = (tdir / "gdb.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_path),
                    "--offline",
                    "--max-seconds",
                    "20",
                    "--gdb",
                    str(port),
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(sum_path),
                ],
                cwd=str(tdir),
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", port))
                        break
                    except OSError:
                        time.sleep(0.05)

                with sock:
                    sock.sendall(_rsp_pack("c"))
                    stop_pkt = _rsp_recv_packet(sock)
                    self.assertTrue(stop_pkt.startswith("T05"), stop_pkt)

                    # Query 'monitor va2pa 0x4000205120' -> must decode [1GB Huge Page PDPTE.PS=1] -> PA=0x0000000100205120!
                    mon_cmd = "va2pa 0x4000205120"
                    sock.sendall(_rsp_pack("qRcmd," + mon_cmd.encode("ascii").hex()))
                    va2pa_txt = bytes.fromhex(_rsp_recv_packet(sock)).decode("ascii", errors="replace")
                    self.assertIn("1GB Huge Page PDPTE.PS=1", va2pa_txt, va2pa_txt)
                    self.assertIn("PA=0x0000000100205120", va2pa_txt, va2pa_txt)

                    # Also read [0x4000205120] directly through GDB 'm' packet!
                    sock.sendall(_rsp_pack("m4000205120,8"))
                    val_u64 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(val_u64, 0xCAFEBABEDEADBEEF)

                    sock.sendall(_rsp_pack("c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                rc = proc.wait(timeout=15)
                log_f.close()
                self.assertEqual(rc, 0)
                summary = json.loads(sum_path.read_text(encoding="utf-8"))
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            finally:
                if not log_f.closed:
                    log_f.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    def test_active_worker_tlb_shootdown_on_pte_remap_and_unmap(self) -> None:
        """Verify an active PsCreateSystemThread worker engine immediately observes cross-CPU PTE remaps and Present=0 unmaps without stale CPUTLB hits."""
        imports = [
            "__C_specific_handler",
            "MmPteBase",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmGetPhysicalAddress",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ZwWaitForSingleObject",
            "ZwClose",
        ]

        # .data layout:
        # 0x3000..0x301F : EvWorkerWarmed
        # 0x3020..0x303F : EvRemapDone
        # 0x3040..0x305F : EvWorkerReadRemap
        # 0x3060..0x307F : EvUnmapDone
        # 0x3080         : SharedPageVa
        # 0x3088         : AltPagePhys
        # 0x3090         : WorkerHandle
        # 0x30A0         : WorkerInitialVal (expect 0x1111111111111111)
        # 0x30A8         : WorkerRemappedVal(expect 0x2222222222222222)
        # 0x30B0         : WorkerUnmapFaultCaught (expect 1)
        data_init = bytearray(0x200)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x58)

            for ev_rva in (0x3000, 0x3020, 0x3040, 0x3060):
                a.lea_reg_rva(RCX, ev_rva)
                a.mov_reg_imm64(RDX, 1)
                a.xor_reg_reg(R8)
                a.call_iat(iat["KeInitializeEvent"])

            # Allocate 2 contiguous 4KB pages: Page0 = SharedPageVa, Page1 = AltPage
            a.mov_reg_imm64(RCX, 0x2000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)  # R12 = SharedPageVa
            a.mov_rva64_rax(0x3080)

            a.mov_reg_imm64(RAX, 0x1111111111111111)
            a.emit(b"\x49\x89\x04\x24")  # [R12] = 0x1111...
            a.mov_reg_imm64(RAX, 0x2222222222222222)
            a.emit(b"\x49\x89\x84\x24\x00\x10\x00\x00")  # [R12 + 0x1000] = 0x2222...

            a.mov_reg_reg(RCX, R12)
            a.emit(b"\x48\x81\xC1\x00\x10\x00\x00")  # RCX = R12 + 0x1000
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.mov_reg_reg(R13, RAX)  # R13 = AltPagePhys

            # Compute Self-Ref PTE slot for SharedPageVa (R12): MmPteBase + (((R12 >> 12) & 0xFFFFFFFFF) << 3)
            a.mov_rax_rva64(iat["MmPteBase"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R14, R12)
            a.emit(b"\x49\xC1\xEE\x0C")  # shr r14, 12
            a.mov_reg_imm64(RCX, 0xFFFFFFFFF)
            a.emit(b"\x49\x21\xCE")      # and r14, rcx
            a.emit(b"\x49\xC1\xE6\x03")  # shl r14, 3
            a.emit(b"\x49\x01\xC6")      # add r14, rax -> R14 = PteSlotVa

            # Spawn worker thread
            a.lea_reg_rva(RCX, 0x3090)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "tlb_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Wait until worker has read [SharedPageVa] and warmed its engine CPUTLB!
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Remap SharedPageVa's PTE -> AltPagePhys | 0x63
            a.mov_reg_reg(RAX, R13)
            a.emit(b"\x48\x83\xC8\x63")
            a.emit(b"\x49\x89\x06")  # mov [r14], rax

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            # Wait for worker to read remapped value, then unmap SharedPageVa (PTE = 0)!
            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.xor_reg_reg(RAX)
            a.emit(b"\x49\x89\x06")  # mov [r14], 0 (Present = 0!)

            a.lea_reg_rva(RCX, 0x3060)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Assert worker observed initial 0x1111..., remapped 0x2222..., and faulted (#PF) after Present=0 shootdown!
            a.mov_rax_rva64(0x30A0)
            a.mov_reg_imm64(RCX, 0x1111111111111111)
            a.cmp_rax_reg(RCX)
            a.jz("w_init_ok")
            a.mov_reg_imm64(RAX, 0xC0000F51)
            a.jmp_label("epilog")
            a.label("w_init_ok")

            a.mov_rax_rva64(0x30A8)
            a.mov_reg_imm64(RCX, 0x2222222222222222)
            a.cmp_rax_reg(RCX)
            a.jz("w_remap_ok")
            a.mov_reg_imm64(RAX, 0xC0000F52)
            a.jmp_label("epilog")
            a.label("w_remap_ok")

            a.mov_rax_rva64(0x30B0)
            a.cmp_eax_imm32(1)
            a.jz("w_unmap_fault_ok")
            a.mov_reg_imm64(RAX, 0xC0000F53)
            a.jmp_label("epilog")
            a.label("w_unmap_fault_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker function with .pdata SEH scope around the post-unmap read
            a.label("tlb_worker")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.label("tlb_worker_prolog_end")

            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(R12, RAX)
            a.emit(b"\x49\x8B\x04\x24")  # Warm CPUTLB: mov rax, [r12]
            a.mov_rva64_rax(0x30A0)

            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Must read remapped 0x2222222222222222 (NOT stale 0x1111111111111111!)
            a.emit(b"\x49\x8B\x04\x24")
            a.mov_rva64_rax(0x30A8)

            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.lea_reg_rva(RCX, 0x3060)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.label("worker_try_unmapped")
            a.emit(b"\x49\x8B\x04\x24")  # MUST fault #PF on WorkerUc!
            a.label("worker_try_unmapped_end")
            a.jmp_label("worker_exit")

            a.label("worker_caught_pf")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x30B0)

            a.label("worker_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            a.label("tlb_worker_end")

            a.label("cspec_thunk_w")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_worker_unwind(a: Asm64, iat: dict[str, int], unw_base_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            psize = a.labels["tlb_worker_prolog_end"] - a.labels["tlb_worker"]
            hdr = struct.pack("<BBBB", 0x09, psize, 2, 0)
            codes = struct.pack("<BBBB", psize, 0x52, 2, 0xC0)  # sub rsp 0x30 (5*8+8), push r12
            unw = hdr + codes + struct.pack("<I", a.labels["cspec_thunk_w"]) + struct.pack(
                "<IIIII",
                1,
                a.labels["worker_try_unmapped"],
                a.labels["worker_try_unmapped_end"],
                1,
                a.labels["worker_caught_pf"],
            )
            return unw, [(a.labels["tlb_worker"], a.labels["tlb_worker_end"], unw_base_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_worker_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
