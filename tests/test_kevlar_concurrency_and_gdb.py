#!/usr/bin/env python3
"""Round-2 concurrency (CR8, CriticalRegion, ERESOURCE, 4-worker pool stress) and GDB RSP tests."""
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
class TestKevlarConcurrencyAndGdb(KevlarTestBase):
    def test_cr8_irql_critical_region_eresource_contention_and_4thread_pool_stress(self) -> None:
        imports = [
            "KfRaiseIrql",
            "KeLowerIrql",
            "KeGetCurrentIrql",
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegion",
            "KeAreApcsDisabled",
            "ExInitializeResourceLite",
            "ExAcquireResourceExclusiveLite",
            "ExTryToAcquireResourceExclusiveLite",
            "ExReleaseResourceLite",
            "ExDeleteResourceLite",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwClose",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x48)

            # 1) KfRaiseIrql(2) returns OldIrql (0) AND updates inline CR8, gs:[0x50] (_KPCR.Irql), and KeGetCurrentIrql()!
            a.mov_reg_imm64(RCX, 2)
            a.call_iat(iat["KfRaiseIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.fail_if_nonzero_eax(1, "epilog")
            a.emit(b"\x44\x0F\x20\xC0")  # mov rax, cr8
            a.cmp_eax_imm32(2)
            a.jz("cr8_two_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("cr8_two_ok")
            a.emit(b"\x65\x0F\xB6\x04\x25\x50\x00\x00\x00")  # movzx eax, byte ptr gs:[0x50]
            a.cmp_eax_imm32(2)
            a.jz("kpcr_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("kpcr_irql_ok")
            # Inline __writecr8(1) -> KeGetCurrentIrql() == 1, then KeLowerIrql(0) -> mov rax, cr8 == 0
            a.mov_reg_imm64(RCX, 1)
            a.emit(b"\x44\x0F\x22\xC1")  # mov cr8, rcx
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            a.cmp_eax_imm32(1)
            a.jz("write_cr8_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("write_cr8_ok")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeLowerIrql"])
            a.emit(b"\x44\x0F\x20\xC0")
            a.fail_if_nonzero_eax(5, "epilog")

            # 2) KeEnterCriticalRegion -> gs:[0x188]->KernelApcDisable (+0x1E4) == -1 & KeAreApcsDisabled() == 1
            a.call_iat(iat["KeEnterCriticalRegion"])
            a.call_iat(iat["KeAreApcsDisabled"])
            a.test_al_al()
            a.jnz("apc_dis_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("apc_dis_ok")
            a.emit(b"\x65\x48\x8B\x04\x25\x88\x01\x00\x00")
            a.emit(b"\x0F\xBF\x80\xE4\x01\x00\x00")
            a.cmp_eax_imm32(0xFFFFFFFF)
            a.jz("kapc_field_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("kapc_field_ok")
            a.call_iat(iat["KeLeaveCriticalRegion"])
            a.call_iat(iat["KeAreApcsDisabled"])
            a.test_al_al()
            a.jz("apc_reenabled_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("apc_reenabled_ok")

            # 3) _ERESOURCE exclusive contention + 4 concurrent PsCreateSystemThread workers stressing pool & RDMSR(IA32_GS_BASE)
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExInitializeResourceLite"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExAcquireResourceExclusiveLite"])
            a.test_al_al()
            a.jnz("res_acq_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("res_acq_ok")

            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.xor_reg_reg(R12)
            a.label("spawn_loop")
            a.lea_reg_rva(RCX, 0x3200)
            a.emit(b"\x4A\x8D\x0C\xE1")
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "stress_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R12)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.lea_reg_rva(RAX, 0x3200)
            a.emit(b"\x4A\x8B\x0C\xE0")
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3240)
            a.emit(b"\x4A\x8D\x04\xE0")
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, R9)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.lea_reg_rva(RAX, 0x3200)
            a.emit(b"\x4A\x8B\x0C\xE0")
            a.call_iat(iat["ZwClose"])

            a.emit(b"\x49\xFF\xC4\x49\x83\xFC\x04")
            a.jb("spawn_loop")

            a.label("wait_workers_contended")
            a.mov_rax_rva64(0x3010)
            a.cmp_eax_imm32(4)
            a.jb("wait_workers_contended")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExReleaseResourceLite"])

            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.xor_reg_reg(R12)
            a.label("join_loop")
            a.lea_reg_rva(RAX, 0x3240)
            a.emit(b"\x4A\x8B\x0C\xE0")
            a.mov_reg_reg(R13, RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ObfDereferenceObject"])
            a.emit(b"\x49\xFF\xC4\x49\x83\xFC\x04")
            a.jb("join_loop")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExDeleteResourceLite"])

            a.mov_rax_rva64(0x3020)
            a.fail_if_nonzero_eax(14, "epilog")
            a.mov_rax_rva64(0x3018)
            a.cmp_eax_imm32(4)
            a.jz("all_workers_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("all_workers_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("stress_worker")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x38)

            a.mov_reg_imm64(RCX, 0xC0000101)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.emit(b"\x65\x48\x8B\x0C\x25\x18\x00\x00\x00")
            a.cmp_rax_reg(RCX)
            a.jnz("worker_err")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExTryToAcquireResourceExclusiveLite"])
            a.test_al_al()
            a.jnz("worker_err")

            a.lea_reg_rva(RAX, 0x3010)
            a.emit(b"\xF0\x48\xFF\x00")

            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.mov_reg_imm64(R12, 16)
            a.label("pool_loop")
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x180)
            a.mov_reg_imm64(R8, 0x53747253)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.test_rax_rax()
            a.jz("worker_err")
            a.mov_reg_reg(RBX, RAX)
            a.mov_reg_imm64(RCX, 0xA5A5F0F012345678)
            a.emit(b"\x48\x89\x0B\x48\x39\x0B")
            a.jnz("worker_err")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.emit(b"\x49\xFF\xCC")
            a.jnz("pool_loop")

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExAcquireResourceExclusiveLite"])
            a.test_al_al()
            a.jz("worker_err")
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExReleaseResourceLite"])

            a.lea_reg_rva(RAX, 0x3018)
            a.emit(b"\xF0\x48\xFF\x00")
            a.jmp_label("worker_exit")

            a.label("worker_err")
            a.lea_reg_rva(RAX, 0x3020)
            a.emit(b"\xF0\x48\xFF\x00")

            a.label("worker_exit")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x38)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            if summary.get("backend", {}).get("active") == "unicorn":
                self.assertGreater(summary.get("total_insns", 0), 200, json.dumps(summary, indent=2))

    def test_gdb_rsp_live_attach_registers_memory_breakpoint_step_and_continue(self) -> None:
        assert self.kevlar_exe is not None
        imports = ["KeGetCurrentIrql"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.label("bp_target")
            a.emit(b"\x90")
            a.mov_rax_rva64(0x3000)
            a.cmp_eax_imm32(0x1337C0DE)
            a.jz("gdb_patch_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("gdb_patch_ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        bp_rva_holder: dict[str, int] = {}

        def wrap_builder(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code(a, iat)
            bp_rva_holder["bp_rva"] = a.labels["bp_target"]
            return ep

        sys_bytes = build_synthetic_sys(imports, wrap_builder)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            gdb_port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_path = tdir / "synth_gdb.sys"
            drv_path.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir(exist_ok=True)
            summary_path = tdir / "summary.json"
            log_file = (tdir / "gdb_stdout.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_path),
                    "--offline",
                    "--max-seconds",
                    "20",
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
                    sup = _rsp_recv_packet(sock)
                    self.assertIn("qXfer:features:read+", sup)

                    sock.sendall(_rsp_pack("qXfer:features:read:target.xml:0,3ff"))
                    xml = _rsp_recv_packet(sock)
                    self.assertIn("i386:x86-64", xml)

                    sock.sendall(_rsp_pack("?"))
                    self.assertEqual(_rsp_recv_packet(sock), "S05")

                    sock.sendall(_rsp_pack("g"))
                    g_hex = _rsp_recv_packet(sock)
                    self.assertGreaterEqual(len(g_hex), 17 * 16)
                    entry_rip = struct.unpack("<Q", bytes.fromhex(g_hex[16 * 16 : 17 * 16]))[0]
                    drv_base = entry_rip - 0x1000

                    sock.sendall(_rsp_pack(f"m{drv_base:x},2"))
                    self.assertEqual(_rsp_recv_packet(sock).lower(), "4d5a")

                    bp_addr = drv_base + bp_rva_holder["bp_rva"]
                    sock.sendall(_rsp_pack(f"Z0,{bp_addr:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("c"))
                    stop1 = _rsp_recv_packet(sock)
                    self.assertTrue(stop1.startswith(("S05", "T05")), stop1)

                    sock.sendall(_rsp_pack("p10"))
                    rip_at_bp = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_at_bp, bp_addr)

                    sock.sendall(_rsp_pack(f"z0,{bp_addr:x},1"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("s"))
                    stop2 = _rsp_recv_packet(sock)
                    self.assertTrue(stop2.startswith(("S05", "T05")), stop2)
                    sock.sendall(_rsp_pack("p10"))
                    rip_after_step = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_after_step, bp_addr + 1)

                    data_va = drv_base + 0x3000
                    patch_hex = struct.pack("<I", 0x1337C0DE).hex()
                    sock.sendall(_rsp_pack(f"M{data_va:x},4:{patch_hex}"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("c"))
                    exit_pkt = _rsp_recv_packet(sock)
                    self.assertEqual(exit_pkt, "W00")

                rc = proc.wait(timeout=15)
                log_file.close()
                self.assertEqual(rc, 0, (tdir / "gdb_stdout.log").read_text(encoding="utf-8", errors="replace"))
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
