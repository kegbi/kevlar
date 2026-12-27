#!/usr/bin/env python3
"""Integration tests for Iteration 9: NDIS/WFP/WSK, GDB stub fixes, Snapshot v4 & DiagCenter."""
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
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]

DATA_RVA = 0x6000
DATA_SIZE = 0x4000


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _rsp_pack(payload: str) -> bytes:
    raw = payload.encode("ascii")
    csum = sum(raw) & 0xFF
    return b"$" + raw + f"#{csum:02x}".encode("ascii")


def _rsp_recv_raw(sock: socket.socket) -> tuple[str, bool]:
    """Reads one RSP packet, returning (payload, ack_seen)."""
    ack_seen = False
    while True:
        ch = sock.recv(1)
        if not ch:
            raise EOFError("GDB socket closed")
        if ch == b"+":
            ack_seen = True
            continue
        if ch == b"-":
            continue
        if ch == b"$":
            break
    data = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise EOFError("GDB socket closed mid-packet")
        if ch == b"#":
            break
        data.extend(ch)
    sock.recv(2)
    sock.sendall(b"+")
    return data.decode("ascii", errors="replace"), ack_seen


def _rsp_recv(sock: socket.socket) -> str:
    pkt, _ = _rsp_recv_raw(sock)
    return pkt


def _emit_mov_rva64_imm(a: Asm64, rva: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rva64_rax(rva)


def _emit_mov_rva64_label(a: Asm64, rva: int, lbl: str) -> None:
    a.lea_reg_label(RAX, lbl)
    a.mov_rva64_rax(rva)


def _emit_expect_eax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_{code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _emit_expect_nonzero_rax(a: Asm64, code: int, epilog: str) -> None:
    ok = f"_nz_{code}_{len(a.buf)}"
    a.emit(b"\x48\x85\xC0")  # test rax, rax
    a.jnz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _prolog(a: Asm64, stack: int = 0x60) -> None:
    a.push_reg(RBX)
    a.push_reg(R12)
    a.push_reg(R13)
    a.push_reg(R14)
    a.push_reg(R15)
    a.sub_rsp(stack)


def _epilog(a: Asm64, stack: int = 0x60) -> None:
    a.add_rsp(stack)
    a.pop_reg(R15)
    a.pop_reg(R14)
    a.pop_reg(R13)
    a.pop_reg(R12)
    a.pop_reg(RBX)
    a.ret()


def _emit_init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarNetGdbAndSnapshotV4(KevlarTestBase):
    def _assert_entry_ok(self, cp: subprocess.CompletedProcess, summary: dict) -> None:
        self.assertEqual(
            int(summary["driver_entry_status"], 16),
            0,
            json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:],
        )
        self.assertEqual(summary.get("unimplemented_stubs", []), [], json.dumps(summary, indent=2))

    # ------------------------------------------------------------------
    # 1. NDIS (lifecycle, sync, mem, NBL pool, multi-MDL gather, device)
    # ------------------------------------------------------------------
    def test_ndis_exports_nbl_gather_and_lifecycle(self) -> None:
        ndis_fns = [
            "NdisRegisterProtocolDriver", "NdisDeregisterProtocolDriver",
            "NdisFRegisterFilterDriver", "NdisFDeregisterFilterDriver",
            "NdisMRegisterMiniportDriver", "NdisMDeregisterMiniportDriver",
            "NdisOpenAdapterEx", "NdisCloseAdapterEx",
            "NdisMSetMiniportAttributes", "NdisMIndicateStatusEx",
            "NdisGetVersion", "NdisOidRequest",
            "NdisSendNetBufferLists", "NdisFSendNetBufferLists",
            "NdisFSendNetBufferListsComplete", "NdisMSendNetBufferListsComplete",
            "NdisFReturnNetBufferLists",
            "NdisMRegisterScatterGatherDma", "NdisMDeregisterScatterGatherDma",
            "NdisAllocateMemoryWithTagPriority", "NdisFreeMemory",
            "NdisAllocateSpinLock", "NdisFreeSpinLock",
            "NdisAcquireSpinLock", "NdisReleaseSpinLock",
            "NdisInitializeEvent", "NdisSetEvent", "NdisResetEvent", "NdisWaitEvent",
            "NdisAllocateRWLock", "NdisFreeRWLock",
            "NdisAllocateNetBufferListPool", "NdisFreeNetBufferListPool",
            "NdisAllocateNetBufferAndNetBufferList", "NdisFreeNetBufferList",
            "NdisAllocateNetBufferList", "NdisAllocateNetBufferListContext",
            "NdisGetDataBuffer",
            "NdisRegisterDeviceEx", "NdisDeregisterDeviceEx",
            "NdisAllocateIoWorkItem", "NdisFreeIoWorkItem",
        ]
        ntos_fns = ["IoAllocateMdl", "MmBuildMdlForNonPagedPool", "IoFreeMdl"]
        imports = [("ndis.sys", ndis_fns), ("ntoskrnl.exe", ntos_fns)]

        data = bytearray(DATA_SIZE)
        dev_name_len = _put_wstr(data, 0x400, "\\Device\\SynthNdis0")
        sym_name_len = _put_wstr(data, 0x480, "\\DosDevices\\SynthNdis0")
        # 2-part payload across two MDLs for NdisGetDataBuffer gather test
        data[0x500:0x504] = b"\xAA\xBB\xCC\xDD"
        data[0x520:0x524] = b"\x11\x22\x33\x44"

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # NdisGetVersion == 0x00060050
            a.call_iat(iat["ndis.sys!NdisGetVersion"])
            _emit_expect_eax(a, 0x00060050, 1, "epilog")

            # Protocol register / open / oid / close / deregister
            a.mov_reg_imm64(RCX, 0x1111)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x080)
            a.call_iat(iat["ndis.sys!NdisRegisterProtocolDriver"])
            _emit_expect_eax(a, 0, 2, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x080)
            _emit_expect_nonzero_rax(a, 3, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x2222)
            a.lea_reg_rva(R8, DATA_RVA + 0x090)
            a.mov_reg_imm64(R9, 0)
            a.lea_reg_rva(RAX, DATA_RVA + 0x0A0)
            a.emit(b"\x48\x89\x44\x24\x20")  # [rsp+0x20] = &binding
            a.call_iat(iat["ndis.sys!NdisOpenAdapterEx"])
            _emit_expect_eax(a, 0, 4, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x0A0)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x0B0)
            a.call_iat(iat["ndis.sys!NdisOidRequest"])
            _emit_expect_eax(a, 0xC00000BB, 5, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x0A0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisCloseAdapterEx"])
            _emit_expect_eax(a, 0, 6, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ndis.sys!NdisDeregisterProtocolDriver"])

            # Filter register/deregister
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x3333)
            a.lea_reg_rva(R8, DATA_RVA + 0x100)
            a.lea_reg_rva(R9, DATA_RVA + 0x110)
            a.call_iat(iat["ndis.sys!NdisFRegisterFilterDriver"])
            _emit_expect_eax(a, 0, 7, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x110)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisFDeregisterFilterDriver"])

            # Miniport register / attrs / status / dma / deregister
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0x4444)
            a.lea_reg_rva(R9, DATA_RVA + 0x120)
            a.lea_reg_rva(RAX, DATA_RVA + 0x130)
            a.emit(b"\x48\x89\x44\x24\x20")
            a.call_iat(iat["ndis.sys!NdisMRegisterMiniportDriver"])
            _emit_expect_eax(a, 0, 8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x130)
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, DATA_RVA + 0x140)
            a.call_iat(iat["ndis.sys!NdisMSetMiniportAttributes"])
            _emit_expect_eax(a, 0, 9, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, DATA_RVA + 0x140)
            a.call_iat(iat["ndis.sys!NdisMIndicateStatusEx"])
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, DATA_RVA + 0x150)
            a.lea_reg_rva(R8, DATA_RVA + 0x160)
            a.call_iat(iat["ndis.sys!NdisMRegisterScatterGatherDma"])
            _emit_expect_eax(a, 0, 10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x160)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisMDeregisterScatterGatherDma"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ndis.sys!NdisMDeregisterMiniportDriver"])

            # Memory alloc / free
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_imm64(RDX, 0x80)
            a.mov_reg_imm64(R8, 0x54534554)
            a.mov_reg_imm64(R9, 0x10)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTagPriority"])
            _emit_expect_nonzero_rax(a, 11, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x80)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["ndis.sys!NdisFreeMemory"])

            # SpinLock / Event / RWLock
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.call_iat(iat["ndis.sys!NdisAllocateSpinLock"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.call_iat(iat["ndis.sys!NdisAcquireSpinLock"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.call_iat(iat["ndis.sys!NdisReleaseSpinLock"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.call_iat(iat["ndis.sys!NdisFreeSpinLock"])

            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.call_iat(iat["ndis.sys!NdisInitializeEvent"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.call_iat(iat["ndis.sys!NdisSetEvent"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.mov_reg_imm64(RDX, 10)
            a.call_iat(iat["ndis.sys!NdisWaitEvent"])
            _emit_expect_eax(a, 1, 12, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.call_iat(iat["ndis.sys!NdisResetEvent"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.mov_reg_imm64(RDX, 10)
            a.call_iat(iat["ndis.sys!NdisWaitEvent"])
            _emit_expect_eax(a, 0, 13, "epilog")

            a.mov_reg_imm64(RCX, 0)
            a.call_iat(iat["ndis.sys!NdisAllocateRWLock"])
            _emit_expect_nonzero_rax(a, 14, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisFreeRWLock"])

            # Build 2 chained MDLs: mdl1(4B) -> mdl2(4B)
            a.lea_reg_rva(RCX, DATA_RVA + 0x500)
            a.mov_reg_imm64(RDX, 4)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
            a.call_iat(iat["IoAllocateMdl"])
            _emit_expect_nonzero_rax(a, 15, "epilog")
            a.mov_reg_reg(R14, RAX)  # mdl1
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            a.lea_reg_rva(RCX, DATA_RVA + 0x520)
            a.mov_reg_imm64(RDX, 4)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
            a.call_iat(iat["IoAllocateMdl"])
            _emit_expect_nonzero_rax(a, 16, "epilog")
            a.mov_reg_reg(R15, RAX)  # mdl2
            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])
            # mdl1->Next = mdl2
            a.emit(b"\x4D\x89\x3E")  # mov [r14], r15

            # NBL Pool + alloc + context + send + NdisGetDataBuffer gather(8B)
            a.mov_reg_imm64(RCX, 0)
            a.lea_reg_rva(RDX, DATA_RVA + 0x240)
            a.call_iat(iat["ndis.sys!NdisAllocateNetBufferListPool"])
            _emit_expect_nonzero_rax(a, 17, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_reg(R9, R14)  # mdl1 chain
            a.emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00")  # DataOffset=0
            a.emit(b"\x48\xC7\x44\x24\x28\x08\x00\x00\x00")  # DataLength=8
            a.call_iat(iat["ndis.sys!NdisAllocateNetBufferAndNetBufferList"])
            _emit_expect_nonzero_rax(a, 18, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 24)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0x5854434E)
            a.call_iat(iat["ndis.sys!NdisAllocateNetBufferListContext"])
            _emit_expect_eax(a, 0, 19, "epilog")

            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.call_iat(iat["ndis.sys!NdisSendNetBufferLists"])

            # NdisGetDataBuffer(nbl->FirstNetBuffer, 8, storage, 1, 0)
            a.emit(b"\x48\x8B\x4B\x08")  # mov rcx, [rbx+8] (FirstNetBuffer)
            a.mov_reg_imm64(RDX, 8)
            a.lea_reg_rva(R8, DATA_RVA + 0x600)
            a.mov_reg_imm64(R9, 1)
            a.emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00")
            a.call_iat(iat["ndis.sys!NdisGetDataBuffer"])
            _emit_expect_nonzero_rax(a, 20, "epilog")
            a.emit(b"\x8B\x00")  # mov eax, dword[rax] == 0xDDCCBBAA
            _emit_expect_eax(a, 0xDDCCBBAA, 21, "epilog")
            a.emit(b"\x8B\x40\x04")  # mov eax, dword[rax+4] == 0x44332211
            _emit_expect_eax(a, 0x44332211, 22, "epilog")

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ndis.sys!NdisFreeNetBufferList"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ndis.sys!NdisFreeNetBufferListPool"])

            # NdisAllocateNetBufferList + complete/return helpers
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["ndis.sys!NdisAllocateNetBufferList"])
            _emit_expect_nonzero_rax(a, 23, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.call_iat(iat["ndis.sys!NdisFSendNetBufferLists"])
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["ndis.sys!NdisFSendNetBufferListsComplete"])
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["ndis.sys!NdisMSendNetBufferListsComplete"])
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["ndis.sys!NdisFReturnNetBufferLists"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ndis.sys!NdisFreeNetBufferList"])

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoFreeMdl"])
            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["IoFreeMdl"])

            # NdisRegisterDeviceEx / DeregisterDeviceEx / WorkItem
            _emit_init_us(a, DATA_RVA + 0x300, DATA_RVA + 0x400, dev_name_len)
            _emit_init_us(a, DATA_RVA + 0x310, DATA_RVA + 0x480, sym_name_len)
            a.lea_reg_rva(RAX, DATA_RVA + 0x340)
            a.lea_reg_rva(R10, DATA_RVA + 0x300)
            a.emit(b"\x4C\x89\x50\x08")  # +0x08 DeviceName
            a.lea_reg_rva(R10, DATA_RVA + 0x310)
            a.emit(b"\x4C\x89\x50\x10")  # +0x10 SymbolicName
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x340)
            a.lea_reg_rva(R8, DATA_RVA + 0x380)
            a.lea_reg_rva(R9, DATA_RVA + 0x388)
            a.call_iat(iat["ndis.sys!NdisRegisterDeviceEx"])
            _emit_expect_eax(a, 0, 24, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x388)
            _emit_expect_nonzero_rax(a, 25, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisDeregisterDeviceEx"])

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ndis.sys!NdisAllocateIoWorkItem"])
            _emit_expect_nonzero_rax(a, 26, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ndis.sys!NdisFreeIoWorkItem"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

        sys_bytes = build_multi_dll_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_ndis_") as td:
            cp, summary = self.run_kevlar(Path(td), sys_bytes)
            self._assert_entry_ok(cp, summary)

    # ------------------------------------------------------------------
    # 2. WFP v0 + v1 classify dispatch via replay + WSK NPI
    # ------------------------------------------------------------------
    def test_wfp_v0_v1_classify_replay_and_wsk_npi(self) -> None:
        wfp_fns = [
            "FwpsCalloutRegister0", "FwpsCalloutRegister1", "FwpsCalloutRegister2", "FwpsCalloutRegister3",
            "FwpsCalloutUnregisterById0", "FwpsCalloutUnregisterByKey0",
            "FwpsInjectionHandleCreate0", "FwpsInjectionHandleDestroy0", "FwpsQueryPacketInjectionState0",
            "FwpsInjectNetworkSendAsync0", "FwpsInjectNetworkReceiveAsync0",
            "FwpsInjectTransportSendAsync0", "FwpsInjectTransportReceiveAsync0", "FwpsInjectForwardAsync0",
            "FwpsAllocateNetBufferAndNetBufferList0", "FwpsFreeNetBufferList0",
            "FwpsAllocateCloneNetBufferList0", "FwpsFreeCloneNetBufferList0",
            "FwpsFlowAssociateContext0", "FwpsFlowRemoveContext0",
            "FwpsAcquireClassifyHandle0", "FwpsReleaseClassifyHandle0",
            "FwpsApplyModifiedLayerData0", "FwpsCompleteOperation0",
            "FwpsRedirectHandleCreate0", "FwpsRedirectHandleDestroy0",
            "FwpmEngineOpen0", "FwpmEngineClose0", "FwpmFilterAdd0", "FwpmCalloutAdd0",
        ]
        wsk_fns = ["WskRegister", "WskDeregister", "WskCaptureProviderNPI", "WskReleaseProviderNPI"]
        imports = [("fwpkclnt.sys", wfp_fns), ("netio.sys", wsk_fns)]

        data = bytearray(DATA_SIZE)
        data[0x00:0x10] = struct.pack("<IHH8s", 0x11223344, 0x5566, 0x7788, b"\x01\x02\x03\x04\x05\x06\x07\x08")
        data[0x40:0x50] = struct.pack("<IHH8s", 0xAABBCCDD, 0x1122, 0x3344, b"\x11\x12\x13\x14\x15\x16\x17\x18")

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)

            # Register v0 callout (6 args): writes ACTION_BLOCK (0x1001) & rights=0x3 if layer==20 && flowCtx==0xCAFE
            _emit_mov_rva64_label(a, DATA_RVA + 0x18, "classify_v0")
            a.mov_reg_imm64(RCX, 0)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.lea_reg_rva(R8, DATA_RVA + 0x80)
            a.call_iat(iat["fwpkclnt.sys!FwpsCalloutRegister0"])
            _emit_expect_eax(a, 0, 1, "epilog")

            # Register v1 callout (7 args): writes ACTION_PERMIT (0x1002) & rights=0x7 if r9==0 && flowCtx==0xBEEF
            _emit_mov_rva64_label(a, DATA_RVA + 0x58, "classify_v1")
            a.mov_reg_imm64(RCX, 0)
            a.lea_reg_rva(RDX, DATA_RVA + 0x40)
            a.lea_reg_rva(R8, DATA_RVA + 0x84)
            a.call_iat(iat["fwpkclnt.sys!FwpsCalloutRegister1"])
            _emit_expect_eax(a, 0, 2, "epilog")

            # Injection handle + NBL + clone + inject + query state + cleanup
            a.mov_reg_imm64(RCX, 2)  # AF_INET
            a.mov_reg_imm64(RDX, 0)
            a.lea_reg_rva(R8, DATA_RVA + 0x90)
            a.call_iat(iat["fwpkclnt.sys!FwpsInjectionHandleCreate0"])
            _emit_expect_eax(a, 0, 3, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x90)
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x44\x24\x28\x20\x00\x00\x00")
            a.lea_reg_rva(RAX, DATA_RVA + 0x98)
            a.emit(b"\x48\x89\x44\x24\x30")
            a.call_iat(iat["fwpkclnt.sys!FwpsAllocateNetBufferAndNetBufferList0"])
            _emit_expect_eax(a, 0, 4, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x98)
            a.mov_reg_reg(R13, RAX)

            # Query injection state before inject == 0
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["fwpkclnt.sys!FwpsQueryPacketInjectionState0"])
            _emit_expect_eax(a, 0, 5, "epilog")

            # Inject async with completion callback
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.emit(b"\x4C\x89\x6C\x24\x20")  # nbl
            a.lea_reg_label(RAX, "inj_done")
            a.emit(b"\x48\x89\x44\x24\x28")  # compFn
            a.emit(b"\x48\xC7\x44\x24\x30\x77\x00\x00\x00")
            a.call_iat(iat["fwpkclnt.sys!FwpsInjectNetworkSendAsync0"])
            _emit_expect_eax(a, 0, 6, "epilog")

            # Query injection state after inject == 1
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 0)
            a.call_iat(iat["fwpkclnt.sys!FwpsQueryPacketInjectionState0"])
            _emit_expect_eax(a, 1, 7, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0xB0)
            _emit_expect_eax(a, 0x77, 8, "epilog")

            # Clone + free
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.lea_reg_rva(RAX, DATA_RVA + 0xA0)
            a.emit(b"\x48\x89\x44\x24\x20")
            a.call_iat(iat["fwpkclnt.sys!FwpsAllocateCloneNetBufferList0"])
            _emit_expect_eax(a, 0, 9, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xA0)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0)
            a.call_iat(iat["fwpkclnt.sys!FwpsFreeCloneNetBufferList0"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["fwpkclnt.sys!FwpsFreeNetBufferList0"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["fwpkclnt.sys!FwpsInjectionHandleDestroy0"])

            # FwpmEngineOpen0 / CalloutAdd0 / FilterAdd0 / EngineClose0
            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_imm64(RDX, 0)
            a.mov_reg_imm64(R8, 0)
            a.mov_reg_imm64(R9, 0)
            a.lea_reg_rva(RAX, DATA_RVA + 0xC0)
            a.emit(b"\x48\x89\x44\x24\x20")
            a.call_iat(iat["fwpkclnt.sys!FwpmEngineOpen0"])
            _emit_expect_eax(a, 0, 10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xC0)
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.mov_reg_imm64(R8, 0)
            a.lea_reg_rva(R9, DATA_RVA + 0xC8)
            a.call_iat(iat["fwpkclnt.sys!FwpmCalloutAdd0"])
            _emit_expect_eax(a, 0, 11, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.mov_reg_imm64(R8, 0)
            a.lea_reg_rva(R9, DATA_RVA + 0xD0)
            a.call_iat(iat["fwpkclnt.sys!FwpmFilterAdd0"])
            _emit_expect_eax(a, 0, 12, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["fwpkclnt.sys!FwpmEngineClose0"])
            _emit_expect_eax(a, 0, 13, "epilog")

            # Flow context / classify / redirect
            a.mov_reg_imm64(RCX, 42)
            a.mov_reg_imm64(RDX, 20)
            a.mov_reg_imm64(R8, 1)
            a.mov_reg_imm64(R9, 0xCAFE)
            a.call_iat(iat["fwpkclnt.sys!FwpsFlowAssociateContext0"])
            _emit_expect_eax(a, 0, 14, "epilog")
            a.mov_reg_imm64(RCX, 42)
            a.mov_reg_imm64(RDX, 20)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["fwpkclnt.sys!FwpsFlowRemoveContext0"])
            _emit_expect_eax(a, 0, 15, "epilog")

            a.mov_reg_imm64(RCX, 0)
            a.mov_reg_imm64(RDX, 0)
            a.lea_reg_rva(R8, DATA_RVA + 0xE0)
            a.call_iat(iat["fwpkclnt.sys!FwpsAcquireClassifyHandle0"])
            _emit_expect_eax(a, 0, 16, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xE0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["fwpkclnt.sys!FwpsReleaseClassifyHandle0"])

            # WSK NPI: Register -> Capture -> check Version==0x0100 & call WskControlClient -> Release -> Deregister
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x120)
            a.call_iat(iat["netio.sys!WskRegister"])
            _emit_expect_eax(a, 0, 17, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x120)
            a.mov_reg_imm64(RDX, 0)
            a.lea_reg_rva(R8, DATA_RVA + 0x140)
            a.call_iat(iat["netio.sys!WskCaptureProviderNPI"])
            _emit_expect_eax(a, 0, 18, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x148)  # Dispatch ptr
            _emit_expect_nonzero_rax(a, 19, "epilog")
            a.mov_reg_reg(R12, RAX)
            a.emit(b"\x0F\xB7\x04\x24" if False else b"\x41\x0F\xB7\x04\x24")  # movzx eax, word [r12]
            _emit_expect_eax(a, 0x0100, 20, "epilog")
            # Call Dispatch->WskControlClient (+0x18) -> STATUS_NOT_SUPPORTED
            a.mov_rax_rva64(DATA_RVA + 0x140)
            a.mov_reg_reg(RCX, RAX)
            a.emit(b"\x41\xFF\x54\x24\x18")  # call [r12+0x18]
            _emit_expect_eax(a, 0xC00000BB, 21, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x120)
            a.call_iat(iat["netio.sys!WskReleaseProviderNPI"])
            # Note: keep WSK registration & callouts alive for replay!

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

            a.label("inj_done")
            a.emit(b"\x48\x89\xC8")  # mov rax, rcx (CompletionContext)
            a.mov_rva64_rax(DATA_RVA + 0xB0)
            a.ret()

            # v0: (inVals=rcx, inMeta=rdx, layerData=r8, filter=r9, flowCtx=[rsp+0x28], classifyOut=[rsp+0x30])
            a.label("classify_v0")
            a.emit(b"\x0F\xB7\x01")          # movzx eax, word [rcx] (layerId)
            a.cmp_eax_imm32(20)
            a.jnz("v0_ret")
            a.emit(b"\x48\x8B\x44\x24\x28")  # flowContext
            a.emit(b"\x48\x3D\xFE\xCA\x00\x00")
            a.jnz("v0_ret")
            a.emit(b"\x4C\x8B\x54\x24\x30")  # r10 = classifyOut
            a.emit(b"\x41\xC7\x02\x01\x10\x00\x00")  # actionType = FWP_ACTION_BLOCK (0x1001)
            a.emit(b"\x41\xC7\x42\x18\x03\x00\x00\x00")  # rights = 0x3
            a.label("v0_ret")
            a.ret()

            # v1: (inVals=rcx, inMeta=rdx, layerData=r8, classifyCtx=r9, filter=[rsp+0x28], flowCtx=[rsp+0x30], classifyOut=[rsp+0x38])
            a.label("classify_v1")
            a.emit(b"\x4D\x85\xC9")          # test r9, r9 (classifyContext == 0)
            a.jnz("v1_ret")
            a.emit(b"\x48\x8B\x44\x24\x30")  # flowContext
            a.emit(b"\x48\x3D\xEF\xBE\x00\x00")
            a.jnz("v1_ret")
            a.emit(b"\x4C\x8B\x54\x24\x38")  # r10 = classifyOut
            a.emit(b"\x41\xC7\x02\x02\x10\x00\x00")  # actionType = FWP_ACTION_PERMIT (0x1002)
            a.emit(b"\x41\xC7\x42\x18\x07\x00\x00\x00")  # rights = 0x7
            a.label("v1_ret")
            a.ret()

        sys_bytes = build_multi_dll_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_wfp_") as td:
            tdir = Path(td)
            replay_path = tdir / "replay.json"
            replay_path.write_text(json.dumps({
                "ops": [
                    {"op": "fire_wfp_classify", "callout_id": 1, "layer_id": 20, "flow_context": "0xcafe", "in_hex": "45000014"},
                    {"op": "fire_wfp_classify", "callout_id": 2, "layer_id": 44, "flow_context": "0xbeef", "in_hex": "45000028"},
                ]
            }), encoding="utf-8")
            cp, summary = self.run_kevlar(tdir, sys_bytes, extra_args=["--replay-ioctl", str(replay_path)])
            self._assert_entry_ok(cp, summary)
            replays = summary.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 2, json.dumps(replays, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0)
            self.assertEqual(int(replays[0]["action_type"], 16), 0x1001)
            self.assertEqual(int(replays[0]["rights"], 16), 0x3)
            self.assertEqual(int(replays[1]["status"], 16), 0)
            self.assertEqual(int(replays[1]["action_type"], 16), 0x1002)
            self.assertEqual(int(replays[1]["rights"], 16), 0x7)

    # ------------------------------------------------------------------
    # 3. GDB stub: bad checksum NACK, oversize NACK, watchpoint, c <bp>,
    #    INT 3 explicit RIP rewrite, monitor threads
    # ------------------------------------------------------------------
    def test_gdb_checksum_watchpoint_redirect_bp_int3_and_threads(self) -> None:
        bp_holder: dict[str, int] = {}

        def build(a: Asm64, _iat: dict[str, int]) -> None:
            _prolog(a, 0x20)
            a.lea_reg_rva(R10, 0x3000)
            a.emit(b"\x41\xC7\x02\x11\x22\x33\x44")  # mov dword [r10], 0x44332211
            bp_holder["bp_rva"] = 0x1000 + len(a.buf)
            a.emit(b"\x90")  # nop (bp target for c <bp>)
            bp_holder["int3_rva"] = 0x1000 + len(a.buf)
            a.emit(b"\xCC")  # INT 3 target
            a.emit(b"\x90")
            a.xor_reg_reg(RAX)
            _epilog(a, 0x20)

        sys_bytes = build_synthetic_sys([], build)
        gdb_port = _pick_free_port()
        with tempfile.TemporaryDirectory(prefix="kevlar_gdb9_") as td:
            tdir = Path(td)
            drv = tdir / "synth_gdb9.sys"
            drv.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir()
            sum_path = tdir / "summary.json"
            log_path = tdir / "gdb.log"

            with log_path.open("w", encoding="utf-8") as logf:
                proc = subprocess.Popen(
                    [
                        str(self.kevlar_exe), str(drv), "--offline", "--max-seconds", "20",
                        "--gdb", str(gdb_port), "--out-dir", str(out_dir), "--summary-json", str(sum_path),
                    ],
                    cwd=str(tdir), stdout=logf, stderr=subprocess.STDOUT,
                )
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(10.0)
                    for _ in range(100):
                        try:
                            sock.connect(("127.0.0.1", gdb_port))
                            break
                        except OSError:
                            time.sleep(0.1)

                    with sock:
                        # Bad checksum -> must NACK '-'
                        sock.sendall(b"$?#ff")
                        self.assertEqual(sock.recv(1), b"-")

                        # Valid packet after NACK -> must ACK '+' and reply S05
                        sock.sendall(_rsp_pack("?"))
                        pkt, ack = _rsp_recv_raw(sock)
                        self.assertTrue(ack)
                        self.assertEqual(pkt, "S05")

                        # Oversize packet (> 0x10000) -> must NACK '-'
                        big = b"m" + (b"0" * 0x10010)
                        big_sum = sum(big) & 0xFF
                        sock.sendall(b"$" + big + f"#{big_sum:02x}".encode("ascii"))
                        self.assertEqual(sock.recv(1), b"-")

                        # Read entry RIP via 'g'
                        sock.sendall(_rsp_pack("g"))
                        g_hex = _rsp_recv(sock)
                        entry_rip = struct.unpack("<Q", bytes.fromhex(g_hex[16 * 16 : 17 * 16]))[0]
                        drv_base = entry_rip - 0x1000
                        watch_va = drv_base + 0x3000
                        bp_va = drv_base + bp_holder["bp_rva"]
                        int3_va = drv_base + bp_holder["int3_rva"]

                        # monitor threads
                        sock.sendall(_rsp_pack("qRcmd," + b"threads".hex()))
                        threads_hex = _rsp_recv(sock)
                        threads_txt = bytes.fromhex(threads_hex).decode("ascii", errors="replace")
                        self.assertIn("primary", threads_txt)

                        # On-demand watchpoint Z2
                        sock.sendall(_rsp_pack(f"Z2,{watch_va:x},4"))
                        self.assertEqual(_rsp_recv(sock), "OK")
                        sock.sendall(_rsp_pack("c"))
                        wp_stop = _rsp_recv(sock)
                        self.assertIn("watch:", wp_stop, wp_stop)
                        sock.sendall(_rsp_pack(f"z2,{watch_va:x},4"))
                        self.assertEqual(_rsp_recv(sock), "OK")

                        # Redirect-over-BP: set BP at bp_va, then c <bp_va> -> MUST hit bp_va!
                        sock.sendall(_rsp_pack(f"Z0,{bp_va:x},1"))
                        self.assertEqual(_rsp_recv(sock), "OK")
                        sock.sendall(_rsp_pack(f"c{bp_va:x}"))
                        bp_stop = _rsp_recv(sock)
                        self.assertTrue(bp_stop.startswith(("S05", "T05")), bp_stop)
                        sock.sendall(_rsp_pack("p10"))
                        self.assertEqual(struct.unpack("<Q", bytes.fromhex(_rsp_recv(sock)))[0], bp_va)
                        sock.sendall(_rsp_pack(f"z0,{bp_va:x},1"))
                        self.assertEqual(_rsp_recv(sock), "OK")

                        # INT 3 explicit RIP rewrite back to int3_va
                        sock.sendall(_rsp_pack("c"))
                        int3_stop = _rsp_recv(sock)
                        self.assertTrue(int3_stop.startswith(("S05", "T05")), int3_stop)
                        sock.sendall(_rsp_pack("p10"))
                        self.assertEqual(struct.unpack("<Q", bytes.fromhex(_rsp_recv(sock)))[0], int3_va)
                        # Write RIP explicitly back to int3_va -> should resume at int3_va and trap on 0xCC again
                        sock.sendall(_rsp_pack(f"P10={struct.pack('<Q', int3_va).hex()}"))
                        self.assertEqual(_rsp_recv(sock), "OK")
                        sock.sendall(_rsp_pack("c"))
                        int3_stop2 = _rsp_recv(sock)
                        self.assertTrue(int3_stop2.startswith(("S05", "T05")), int3_stop2)
                        sock.sendall(_rsp_pack("p10"))
                        self.assertEqual(struct.unpack("<Q", bytes.fromhex(_rsp_recv(sock)))[0], int3_va)

                        # Step past INT 3 to finish cleanly
                        sock.sendall(_rsp_pack("c"))
                        self.assertEqual(_rsp_recv(sock), "W00")
                    rc = proc.wait(timeout=15)
                    self.assertEqual(rc, 0, log_path.read_text(encoding="utf-8", errors="replace")[-2000:])
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

if __name__ == "__main__":
    unittest.main()
