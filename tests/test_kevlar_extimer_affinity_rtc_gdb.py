#!/usr/bin/env python3
"""Regression tests for KEVLAR high-resolution Ex*Timer APIs, thread CPU affinity, KeRegisterBoundCallback (#BR INT 5), HalQuery/SetRealTimeClock + ZwSetSystemTime, Executive callbacks (\\Callback\\PowerState, \\Callback\\ProcessorAdd, \\Callback\\SetSystemTime), NtQuerySystemInformation(0x1C/0x6B/0x7C), and live GDB pause clock/watchdog freeze."""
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
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _rsp_pack_bytes(payload: bytes) -> bytes:
    csum = sum(payload) & 0xFF
    return b"$" + payload + f"#{csum:02x}".encode("ascii")


def _rsp_pack(payload: str) -> bytes:
    return _rsp_pack_bytes(payload.encode("ascii"))


def _rsp_recv_packet(sock: socket.socket) -> str:
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF waiting for GDB packet '$'")
        if ch == b"$":
            break
    body = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF inside GDB packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarExTimerAffinityRtcGdb(KevlarTestBase):
    def test_extimer_affinity_bound_cb_rtc_sysinfo_and_ex_callbacks(self) -> None:
        """Verify ExAllocateTimer/ExSetTimer/ExCancelTimer/ExDeleteTimer/ExSetTimerResolution, NtQuerySystemInformation(0x1C/0x6B/0x7C) in ProcVmMap, KeSetSystem[Group]AffinityThread[Ex], KeRegisterBoundCallback (#BR INT 5), HalSet/QueryRealTimeClock + CMOS 0x70/0x71 + ZwSetSystemTime, and snapshot-persisted \\Callback\\PowerState/ProcessorAdd/SetSystemTime."""
        imports = [
            "__C_specific_handler",
            "RtlInitUnicodeString",
            "ExSetTimerResolution",
            "ExQueryTimerResolution",
            "ExAllocateTimer",
            "ExSetTimer",
            "ExCancelTimer",
            "ExDeleteTimer",
            "KeDelayExecutionThread",
            "KeWaitForSingleObject",
            "KeGetCurrentIrql",
            "ZwAllocateVirtualMemory",
            "NtQuerySystemInformation",
            "KeSetSystemAffinityThreadEx",
            "KeRevertToUserAffinityThreadEx",
            "KeSetSystemGroupAffinityThread",
            "KeRevertToUserGroupAffinityThread",
            "KeGetCurrentProcessorNumber",
            "KeRegisterBoundCallback",
            "KeDeregisterBoundCallback",
            "HalSetRealTimeClock",
            "HalQueryRealTimeClock",
            "KeQueryInterruptTime",
            "ZwQuerySystemTime",
            "ZwSetSystemTime",
            "ExCreateCallback",
            "ExRegisterCallback",
            "ExUnregisterCallback",
            "IoCreateDevice",
            "IoDeleteDevice",
            "IoRegisterShutdownNotification",
            "DbgPrint",
        ]

        data_init = bytearray(0x800)
        _put_wstr(data_init, 0x000, "\\Callback\\SetSystemTime")
        _put_wstr(data_init, 0x060, "\\Callback\\PowerState")
        _put_wstr(data_init, 0x0C0, "\\Callback\\ProcessorAdd")
        msg = b"EXTIMER_AFFINITY_RTC_EXCALLBACKS_SNAPSHOT_OK\n\x00"
        data_init[0x140 : 0x140 + len(msg)] = msg
        # TIME_FIELDS at 0x3190: 2030-06-15 12:34:56.000 (8 CSHORTs = 16 B)
        struct.pack_into("<hhhhhhhh", data_init, 0x190, 2030, 6, 15, 15, 12, 34, 56, 0)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)  # 5 pushes (40) + 0x60 (96) + 8 ret = 144 (16-byte aligned!)
            a.label("prolog_end")
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # Install DriverUnload and IRP_MJ_SHUTDOWN (0x10 -> +0x70 + 0x80 = +0xF0)
            a.lea_reg_label(RAX, "drv_unload")
            a.emit(b"\x49\x89\x44\x24\x68")
            a.lea_reg_label(RAX, "mj_shutdown")
            a.emit(b"\x49\x89\x84\x24\xF0\x00\x00\x00")

            # --- 1. ExSetTimerResolution / ExQueryTimerResolution + NtQuerySystemInformation(0x1C, 0x6B, 0x7C) in unfaulted ZwAllocateVirtualMemory ---
            a.mov_reg_imm64(RCX, 5000)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExSetTimerResolution"])
            a.cmp_eax_imm32(5000)
            a.jz("res_set_ok")
            a.mov_reg_imm64(RAX, 0xC0000A01)
            a.jmp_label("epilog")
            a.label("res_set_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3204)
            a.lea_reg_rva(R8, 0x3208)
            a.call_iat(iat["ExQueryTimerResolution"])
            a.emit(b"\x8B\x05" + struct.pack("<i", 0x3200 - (a.rva + 6)))
            a.cmp_eax_imm32(156250)
            a.jz("res_max_ok")
            a.mov_reg_imm64(RAX, 0xC0000A02)
            a.jmp_label("epilog")
            a.label("res_max_ok")

            # Allocate unfaulted ProcVmMap user page via ZwAllocateVirtualMemory(-1, &Base[0x3210], 0, &Sz[0x3218], MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
            a.mov_reg_imm64(RAX, 0x2000)
            a.mov_rva64_rax(0x3218)
            a.mov_reg_imm64(RCX, (-1) & 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3210)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3218)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x3210)
            a.mov_reg_reg(R13, RAX)  # Unfaulted ProcVmMap VA!

            # Query 0x1C (SystemTimeAdjustmentInformation), 0x6B (LogicalProcessorAndGroup), 0x7C (QPC) BEFORE guest touches R13!
            a.mov_reg_imm64(RCX, 0x1C)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 12)
            a.lea_reg_rva(R9, 0x3220)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.emit(b"\x41\x8B\x45\x00")  # mov eax, [r13+0] (TimeAdjustment == 5000)
            a.cmp_eax_imm32(5000)
            a.jz("sysinfo_1c_ok")
            a.mov_reg_imm64(RAX, 0xC0000A05)
            a.jmp_label("epilog")
            a.label("sysinfo_1c_ok")

            a.mov_reg_imm64(RCX, 0x6B)
            a.emit(b"\x49\x8D\x55\x40")  # lea rdx, [r13+0x40]
            a.mov_reg_imm64(R8, 0x200)
            a.lea_reg_rva(R9, 0x3220)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(5, "epilog")
            # Under --cpus 6, Core(0x30)+Numa(0x30)+Cache(0x38)+Package(0x30) = 0xC8; GroupInfo[0].ActiveProcessorMask at +0xC8+0x48 = +0x110 from R13+0x40 -> [r13+0x150] == 0x3F
            a.emit(b"\x49\x8B\x85\x50\x01\x00\x00")
            a.cmp_eax_imm32(0x3F)
            a.jz("sysinfo_6b_ok")
            a.mov_reg_imm64(RAX, 0xC0000A06)
            a.jmp_label("epilog")
            a.label("sysinfo_6b_ok")

            a.mov_reg_imm64(RCX, 0x7C)
            a.emit(b"\x49\x8D\x55\x20")  # lea rdx, [r13+0x20]
            a.mov_reg_imm64(R8, 12)
            a.lea_reg_rva(R9, 0x3220)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(6, "epilog")

            # --- 2. High-resolution ExAllocateTimer + sub-ms ExSetTimer(Period=5000 100ns) + ExCancelTimer + ExDeleteTimer(DeleteCallback) + waitable EX_TIMER_NOTIFICATION ---
            a.lea_reg_label(RCX, "ext_timer_cb")
            a.mov_reg_imm64(RDX, 0x1234)
            a.mov_reg_imm64(R8, 0x4)  # EX_TIMER_HIGH_RESOLUTION
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(R14, RAX)

            # EXT_SET_PARAMETERS at 0x3230 (zeroed -> Version=0, Reserved=0, NoWakeTolerance=0)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, (-20000) & 0xFFFFFFFFFFFFFFFF)  # -2.0 ms due
            a.mov_reg_imm64(R8, 5000)  # 0.5 ms (5,000 * 100ns) sub-millisecond period!
            a.lea_reg_rva(R9, 0x3230)
            a.call_iat(iat["ExSetTimer"])

            # Advance virtual clock by 25 ms in 5 x 5ms steps so periodic high-res timer fires >= 3 times!
            a.mov_reg_imm64(RAX, (-50000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3240)
            for _ in range(5):
                a.xor_reg_reg(RCX)
                a.xor_reg_reg(RDX)
                a.lea_reg_rva(R8, 0x3240)
                a.call_iat(iat["KeDelayExecutionThread"])

            a.mov_rax_rva64(0x3250)  # ext_timer_cb hit count
            a.cmp_eax_imm32(2)
            a.jae("ext_periodic_fired_ok")
            a.mov_reg_imm64(RAX, 0xC0000A07)
            a.jmp_label("epilog")
            a.label("ext_periodic_fired_ok")

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExCancelTimer"])
            a.cmp_eax_imm32(1)
            a.jz("ext_cancel_ok")
            a.mov_reg_imm64(RAX, 0xC0000A08)
            a.jmp_label("epilog")
            a.label("ext_cancel_ok")

            # EXT_DELETE_PARAMETERS at 0x3260: Version=0, Reserved=0, DeleteCallback=ext_delete_cb, DeleteContext=0x9988
            a.lea_reg_label(RAX, "ext_delete_cb")
            a.mov_rva64_rax(0x3268)
            a.mov_reg_imm64(RAX, 0x9988)
            a.mov_rva64_rax(0x3270)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.lea_reg_rva(R9, 0x3260)
            # ExCancelTimer already cancelled R14 -> ntoskrnl!ExDeleteTimer returns WasCancelled == FALSE (0) while still firing DeleteCallback!
            a.call_iat(iat["ExDeleteTimer"])
            a.test_rax_rax()
            a.jz("ext_del_ret_ok")
            a.mov_reg_imm64(RAX, 0xC0000A09)
            a.jmp_label("epilog")
            a.label("ext_del_ret_ok")
            a.mov_rax_rva64(0x3278)
            a.cmp_eax_imm32(0x9988)
            a.jz("ext_del_cb_ok")
            a.mov_reg_imm64(RAX, 0xC0000A0A)
            a.jmp_label("epilog")
            a.label("ext_del_cb_ok")

            # Waitable DPC-less EX_TIMER_NOTIFICATION (0x80000000) waited on via KeWaitForSingleObject!
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x80000000)
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(11, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, (-10000) & 0xFFFFFFFFFFFFFFFF)  # 1 ms
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExSetTimer"])

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExDeleteTimer"])

            # --- 3. Thread CPU Affinity coherence across KeGetCurrentProcessorNumber, RDTSCP, RDMSR(0xC0000103/0x1B), and CPUID(1).EBX[31:24] ---
            def emit_verify_cpu(expected_cpu: int, err_code: int) -> None:
                ok1 = f"cpu_num_ok_{expected_cpu}_{len(a.buf)}"
                a.call_iat(iat["KeGetCurrentProcessorNumber"])
                a.cmp_eax_imm32(expected_cpu)
                a.jz(ok1)
                a.mov_reg_imm64(RAX, err_code)
                a.jmp_label("epilog")
                a.label(ok1)

                # RDTSCP -> ECX == expected_cpu
                ok2 = f"rdtscp_ok_{expected_cpu}_{len(a.buf)}"
                a.emit(b"\x0F\x01\xF9")  # rdtscp
                a.mov_reg_reg(RAX, RCX)
                a.cmp_eax_imm32(expected_cpu)
                a.jz(ok2)
                a.mov_reg_imm64(RAX, err_code + 1)
                a.jmp_label("epilog")
                a.label(ok2)

                # CPUID(1) -> EBX[31:24] == expected_cpu (note CPUID clobbers RBX; RBX is scratch here)
                ok3 = f"cpuid_apic_ok_{expected_cpu}_{len(a.buf)}"
                a.mov_reg_imm64(RAX, 1)
                a.xor_reg_reg(RCX)
                a.emit(b"\x0F\xA2")  # cpuid
                a.mov_reg_reg(RAX, RBX)
                a.emit(b"\xC1\xE8\x18")  # shr eax, 24
                a.cmp_eax_imm32(expected_cpu)
                a.jz(ok3)
                a.mov_reg_imm64(RAX, err_code + 2)
                a.jmp_label("epilog")
                a.label(ok3)

            # Switch to CPU 4 via KeSetSystemAffinityThreadEx(1 << 4) -> returns 0 (outermost)
            a.mov_reg_imm64(RCX, 1 << 4)
            a.call_iat(iat["KeSetSystemAffinityThreadEx"])
            a.test_rax_rax()
            a.jz("aff_outer_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000A20)
            a.jmp_label("epilog")
            a.label("aff_outer_zero_ok")
            emit_verify_cpu(4, 0xC0000A21)

            # Nested KeSetSystemGroupAffinityThread({Mask=1<<2, Group=0}, &PrevGroupAff[0x3290])
            a.mov_reg_imm64(RAX, 1 << 2)
            a.mov_rva64_rax(0x3280)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3288)
            a.lea_reg_rva(RCX, 0x3280)
            a.lea_reg_rva(RDX, 0x3290)
            a.call_iat(iat["KeSetSystemGroupAffinityThread"])
            emit_verify_cpu(2, 0xC0000A25)

            # Revert nested group affinity -> back on CPU 4!
            a.lea_reg_rva(RCX, 0x3290)
            a.call_iat(iat["KeRevertToUserGroupAffinityThread"])
            emit_verify_cpu(4, 0xC0000A29)

            # Revert outermost system affinity -> back on CPU 0!
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeRevertToUserAffinityThreadEx"])
            emit_verify_cpu(0, 0xC0000A2D)

            # --- 4. KeRegisterBoundCallback (#BR INT 5 handled without SEH, then deregistered -> SEH 0xC000008C) ---
            a.lea_reg_label(RCX, "bound_cb")
            a.call_iat(iat["KeRegisterBoundCallback"])
            a.fail_if_zero(13, "epilog")
            a.mov_reg_reg(R15, RAX)

            a.emit(b"\xCD\x05")  # INT 5 -> bound_cb returns 1 (BoundExceptionHandled) -> resumes here with 0 SEH!
            a.mov_rax_rva64(0x32B0)
            a.cmp_eax_imm32(1)
            a.jz("bound_handled_ok")
            a.mov_reg_imm64(RAX, 0xC0000A35)
            a.jmp_label("epilog")
            a.label("bound_handled_ok")

            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["KeDeregisterBoundCallback"])
            a.fail_if_nonzero_eax(14, "epilog")

            a.label("try_int5_begin")
            a.emit(b"\xCD\x05")  # INT 5 -> no bound callback -> dispatches STATUS_ARRAY_BOUNDS_EXCEEDED (0xC000008C)!
            a.mov_reg_imm64(RAX, 0xC0000A36)
            a.jmp_label("epilog")
            a.label("try_int5_end")

            a.label("except_int5_handler")
            a.mov_rax_rva64(0x32B8)
            a.cmp_eax_imm32(0xC000008C)
            a.jz("int5_seh_code_ok")
            a.mov_reg_imm64(RAX, 0xC0000A37)
            a.jmp_label("epilog")
            a.label("int5_seh_code_ok")

            # --- 5. HalSetRealTimeClock (2030-06-15 12:34:56) + HalQueryRealTimeClock + CMOS 0x70/0x71 + ZwSetSystemTime + ExCreateCallback/ExRegisterCallback ---
            for idx, str_rva in enumerate((0x3000, 0x3060, 0x30C0)):
                us_rva = 0x3300 + idx * 0x10
                oa_rva = 0x3340 + idx * 0x30
                co_rva = 0x33E0 + idx * 8
                reg_rva = 0x3400 + idx * 8
                cb_lbl = ("cb_set_time", "cb_power_state", "cb_proc_add")[idx]

                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])

                a.mov_reg_imm64(RAX, 0x30)
                a.mov_rva64_rax(oa_rva + 0x00)
                a.lea_reg_rva(RAX, us_rva)
                a.mov_rva64_rax(oa_rva + 0x10)
                a.mov_reg_imm64(RAX, 0x240)  # OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
                a.mov_rva64_rax(oa_rva + 0x18)

                a.lea_reg_rva(RCX, co_rva)
                a.lea_reg_rva(RDX, oa_rva)
                a.xor_reg_reg(R8)  # Create = FALSE (pre-created system callbacks)
                a.mov_reg_imm64(R9, 1)
                a.call_iat(iat["ExCreateCallback"])
                a.fail_if_nonzero_eax(15 + idx, "epilog")

                a.mov_rax_rva64(co_rva)
                a.mov_reg_reg(RCX, RAX)
                a.lea_reg_label(RDX, cb_lbl)
                a.mov_reg_imm64(R8, 0x7000 + idx)
                a.call_iat(iat["ExRegisterCallback"])
                a.fail_if_zero(18 + idx, "epilog")
                a.mov_rva64_rax(reg_rva)

            a.call_iat(iat["KeQueryInterruptTime"])
            a.mov_reg_reg(R15, RAX)

            a.lea_reg_rva(RCX, 0x3190)
            a.call_iat(iat["HalSetRealTimeClock"])
            a.cmp_eax_imm32(1)
            a.jz("rtc_set_ok")
            a.mov_reg_imm64(RAX, 0xC0000A38)
            a.jmp_label("epilog")
            a.label("rtc_set_ok")

            a.lea_reg_rva(RCX, 0x31B0)
            a.call_iat(iat["HalQueryRealTimeClock"])
            a.emit(b"\x0F\xB7\x05" + struct.pack("<i", 0x31B0 - (a.rva + 7)))  # Year
            a.cmp_eax_imm32(2030)
            a.jz("rtc_year_2030_ok")
            a.mov_reg_imm64(RAX, 0xC0000A39)
            a.jmp_label("epilog")
            a.label("rtc_year_2030_ok")

            # Verify CMOS RTC port 0x70 index 0x09 -> port 0x71 returns BCD 0x30 (year 30 of 2030)!
            a.mov_reg_imm64(RAX, 0x09)
            a.emit(b"\xE6\x70")  # out 0x70, al
            a.xor_reg_reg(RAX)
            a.emit(b"\xE4\x71")  # in al, 0x71
            a.cmp_eax_imm32(0x30)
            a.jz("cmos_year_bcd_ok")
            a.mov_reg_imm64(RAX, 0xC0000A3A)
            a.jmp_label("epilog")
            a.label("cmos_year_bcd_ok")

            # Verify InterruptTime remained monotonic (~180s) despite wall-clock jump to 2030!
            a.call_iat(iat["KeQueryInterruptTime"])
            a.cmp_rax_reg(R15)
            a.jae("int_time_monotonic_ok")
            a.mov_reg_imm64(RAX, 0xC0000A3B)
            a.jmp_label("epilog")
            a.label("int_time_monotonic_ok")

            # ZwQuerySystemTime + ZwSetSystemTime(+60s) -> must fire \\Callback\\SetSystemTime synchronously!
            a.lea_reg_rva(RCX, 0x3420)
            a.call_iat(iat["ZwQuerySystemTime"])
            a.fail_if_nonzero_eax(21, "epilog")
            a.mov_rax_rva64(0x3420)
            a.mov_reg_imm64(RCX, 600_000_000)
            a.emit(b"\x48\x01\xC8")
            a.mov_rva64_rax(0x3428)
            a.lea_reg_rva(RCX, 0x3428)
            a.lea_reg_rva(RDX, 0x3430)
            a.call_iat(iat["ZwSetSystemTime"])
            a.fail_if_nonzero_eax(22, "epilog")

            a.mov_rax_rva64(0x3440)  # cb_set_time count
            a.cmp_eax_imm32(1)
            a.jz("set_sys_time_cb_ok")
            a.mov_reg_imm64(RAX, 0xC0000A3C)
            a.jmp_label("epilog")
            a.label("set_sys_time_cb_ok")

            # Create device and register IoRegisterShutdownNotification so unload triggers BOTH PowerState & IRP_MJ_SHUTDOWN!
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3438)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(23, "epilog")

            a.mov_rax_rva64(0x3438)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoRegisterShutdownNotification"])
            a.fail_if_nonzero_eax(24, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            # SEH filter for INT 5: RCX = EXCEPTION_POINTERS*
            a.label("int5_filter")
            a.emit(b"\x48\x8B\x01")      # mov rax, [rcx] (ExceptionRecord)
            a.emit(b"\x8B\x00")          # mov eax, [rax] (ExceptionCode)
            a.mov_rva64_rax(0x32B8)
            a.mov_reg_imm64(RAX, 1)      # EXCEPTION_EXECUTE_HANDLER
            a.ret()

            # VOID ext_timer_cb(PEX_TIMER Timer, PVOID Context)
            a.label("ext_timer_cb")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.cmp_eax_imm32(2)
            a.jnz("ext_cb_out")
            a.mov_rax_rva64(0x3250)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3250)
            a.label("ext_cb_out")
            a.add_rsp(0x28)
            a.ret()

            # VOID ext_delete_cb(PVOID Context)
            a.label("ext_delete_cb")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3278)
            a.ret()

            # BOUND_CALLBACK_STATUS bound_cb(VOID)
            a.label("bound_cb")
            a.mov_rax_rva64(0x32B0)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x32B0)
            a.mov_reg_imm64(RAX, 1)  # BoundExceptionHandled
            a.ret()

            # Executive callbacks: VOID cb(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
            a.label("cb_set_time")
            a.mov_rax_rva64(0x3440)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3440)
            a.ret()

            a.label("cb_power_state")
            a.mov_rax_rva64(0x3448)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3448)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3450)
            a.ret()

            a.label("cb_proc_add")
            a.mov_rax_rva64(0x3458)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3458)
            a.emit(b"\x8B\x42\x04")  # mov eax, [rdx+4] (KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT.NtNumber)
            a.mov_rva64_rax(0x3460)
            a.ret()

            a.label("mj_shutdown")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3468)
            a.xor_reg_reg(RAX)
            a.ret()

            # DriverUnload after snapshot load + replay: verify persisted RTC 2030, timer res 5000, and all callbacks!
            a.label("drv_unload")
            a.sub_rsp(0x38)
            a.lea_reg_rva(RCX, 0x31C0)
            a.call_iat(iat["HalQueryRealTimeClock"])
            a.emit(b"\x0F\xB7\x05" + struct.pack("<i", 0x31C0 - (a.rva + 7)))
            a.cmp_eax_imm32(2030)
            a.jnz("unload_out")

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3204)
            a.lea_reg_rva(R8, 0x3208)
            a.call_iat(iat["ExQueryTimerResolution"])
            a.emit(b"\x8B\x05" + struct.pack("<i", 0x3208 - (a.rva + 6)))
            a.cmp_eax_imm32(5000)
            a.jnz("unload_out")

            # cb_set_time >= 2 (1 in DriverEntry + 1 from replay fire_set_system_time)
            a.mov_rax_rva64(0x3440)
            a.cmp_eax_imm32(2)
            a.jb("unload_out")
            # cb_power_state >= 2 (1 from fire_power_state + 1 from pre-unload IoDispatchRegisteredShutdownNotifications!)
            a.mov_rax_rva64(0x3448)
            a.cmp_eax_imm32(2)
            a.jb("unload_out")
            # cb_proc_add == 2 (Start + Complete states for cpu 3!) and NtNumber == 3
            a.mov_rax_rva64(0x3458)
            a.cmp_eax_imm32(2)
            a.jnz("unload_out")
            a.mov_rax_rva64(0x3460)
            a.cmp_eax_imm32(3)
            a.jnz("unload_out")
            a.mov_rax_rva64(0x3468)
            a.cmp_eax_imm32(1)
            a.jnz("unload_out")

            for reg_rva in (0x3400, 0x3408, 0x3410):
                a.mov_rax_rva64(reg_rva)
                a.mov_reg_reg(RCX, RAX)
                a.call_iat(iat["ExUnregisterCallback"])
            a.mov_rax_rva64(0x3438)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            a.lea_reg_rva(RCX, 0x3140)
            a.call_iat(iat["DbgPrint"])
            a.label("unload_out")
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            # sub rsp, 0x60 -> 12 slots -> (12-1)=11 -> (11<<4)|2 = 0xB2; 5 pushes: R15(9), R14(7), R13(5), R12(3), RBX(1)
            codes = [(prolog_size, 0xB2), (9, 0xF0), (7, 0xE0), (5, 0xD0), (3, 0xC0), (1, 0x30)]
            hdr = bytearray([0x09, prolog_size, len(codes), 0x00])
            for off, op in codes:
                hdr.extend([off, op])
            tail = bytearray(4 + 4 + 16)
            struct.pack_into("<II", tail, 0, iat["__C_specific_handler"], 1)
            struct.pack_into(
                "<IIII",
                tail,
                8,
                a.labels["try_int5_begin"],
                a.labels["try_int5_end"],
                a.labels["int5_filter"],
                a.labels["except_int5_handler"],
            )
            return bytes(hdr) + bytes(tail), [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(
                save_dir,
                sys_bytes,
                extra_args=["--cpus", "6", "--save-snapshot", str(snap_dir)],
            )
            self.assertEqual(sum_save["driver_entry_status"], "0x0", json.dumps(sum_save, indent=2))
            self.assertEqual(sum_save["seh_count"], 1, json.dumps(sum_save, indent=2))
            self.assertEqual(sum_save["unimplemented_stubs"], [])

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "fire_set_system_time", "delta_100ns": 10000000},
                            {"op": "fire_power_state", "arg1": 1, "arg2": 1},
                            {"op": "fire_processor_add", "cpu": 3},
                            {"op": "unload"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            load_dir = tpath / "load_run"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir,
                sys_bytes,
                extra_args=["--cpus", "6", "--load-snapshot", str(snap_dir), "--replay-ioctl", str(replay_path)],
            )
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            self.assertIn("EXTIMER_AFFINITY_RTC_EXCALLBACKS_SNAPSHOT_OK", cp_load.stdout, cp_load.stdout[-2500:])

    def test_gdb_pause_freezes_kusd_clocks_and_watchdog(self) -> None:
        """Verify KusdUpdaterThread, GetEmulatedQpcElapsed, and the --max-seconds watchdog stay completely frozen while paused in GDB."""
        imports = ["KeQueryInterruptTime"]
        rvas: dict[str, int] = {}

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.sub_rsp(0x20)
            a.call_iat(iat["KeQueryInterruptTime"])
            a.mov_reg_reg(R12, RAX)

            a.label("bp_int3")
            a.emit(b"\xCC")

            a.call_iat(iat["KeQueryInterruptTime"])
            a.emit(b"\x4C\x29\xE0")  # sub rax, r12 (guest InterruptTime delta across 2.3s GDB pause)
            a.mov_rva64_rax(0x3020)
            # Must be < 5 ms (50,000 * 100ns); before the seqlock fix, 2.3s pause / 250 = 9.2 ms (> 92,000)!
            a.cmp_eax_imm32(50_000)
            a.jb("pause_freeze_ok")
            a.mov_reg_imm64(RAX, 0xC0000A99)
            a.jmp_label("done")
            a.label("pause_freeze_ok")
            a.xor_reg_reg(RAX)
            a.label("done")
            a.add_rsp(0x20)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        def wrap_code(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code(a, iat)
            rvas["bp_int3"] = a.labels["bp_int3"]
            return ep

        sys_bytes = build_synthetic_sys(imports, wrap_code)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv = tdir / "synth_gdb_freeze.sys"
            drv.write_bytes(sys_bytes)
            out_dir = tdir / "out"
            out_dir.mkdir()
            sum_path = tdir / "summary.json"
            log_fh = (tdir / "gdb_freeze.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv),
                    "--offline",
                    "--max-seconds",
                    "2",
                    "--gdb",
                    str(port),
                    "--out-dir",
                    str(out_dir),
                    "--summary-json",
                    str(sum_path),
                ],
                cwd=str(tdir),
                stdout=log_fh,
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
                    sock.sendall(_rsp_pack("qSupported:multiprocess+;xmlRegisters=i386"))
                    _ = _rsp_recv_packet(sock)

                    # Continue to INT 3
                    sock.sendall(_rsp_pack("c"))
                    stop_pkt = _rsp_recv_packet(sock)
                    self.assertTrue(stop_pkt.startswith("T05"), stop_pkt)

                    # Read KUSER_SHARED_DATA.InterruptTime (0x7FFE0008, 8 bytes) at start of pause
                    sock.sendall(_rsp_pack("m7ffe0008,8"))
                    kusd_t0 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]

                    # Pause for 1.2s (> 1,000 KusdUpdaterThread 1ms ticks)
                    time.sleep(1.2)
                    sock.sendall(_rsp_pack("m7ffe0008,8"))
                    kusd_t1 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(
                        kusd_t1,
                        kusd_t0,
                        f"KUSER_SHARED_DATA.InterruptTime drifted during GDB pause ({kusd_t0} -> {kusd_t1})!",
                    )

                    # Sleep another 1.1s (total pause 2.3s > --max-seconds 2!) to verify WatchdogThread excludes live pause
                    time.sleep(1.1)
                    sock.sendall(_rsp_pack("c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                rc = proc.wait(timeout=15)
                self.assertEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                log_fh.close()

            summary = json.loads(sum_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["stop_reason"], "completed", json.dumps(summary, indent=2))
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))

    def test_extimer_wdm_boundaries_and_logical_proc_relationship(self) -> None:
        """Verify EX_TIMER_HIGH_RESOLUTION|EX_TIMER_NO_WAKE rejection, EX_TIMER_UNLIMITED_TOLERANCE (-1LL), KeQueryLogicalProcessorRelationship, and filtered NtQuerySystemInformationEx(0x6B)."""
        imports = [
            "ExAllocateTimer",
            "ExSetTimer",
            "ExDeleteTimer",
            "KeQueryActiveGroupCount",
            "KeQueryMaximumProcessorCountEx",
            "KeGetProcessorNumberFromIndex",
            "KeQueryLogicalProcessorRelationship",
            "NtQuerySystemInformationEx",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x48)

            # 1) Mutually exclusive EX_TIMER_HIGH_RESOLUTION (4) | EX_TIMER_NO_WAKE (8) = 0xC -> NULL
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x0C)
            a.call_iat(iat["ExAllocateTimer"])
            a.test_rax_rax()
            a.jz("excl_flags_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000B01)
            a.jmp_label("out")
            a.label("excl_flags_rejected_ok")

            # 2) EX_TIMER_NO_WAKE (0x08) accepts EXT_SET_PARAMETERS::NoWakeTolerance == -1LL (EX_TIMER_UNLIMITED_TOLERANCE)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x08)
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(1, "out")
            a.mov_reg_reg(R12, RAX)

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3000)  # Version=0, Reserved=0
            a.mov_reg_imm64(RAX, 0xFFFFFFFFFFFFFFFF)  # EX_TIMER_UNLIMITED_TOLERANCE (-1LL)
            a.mov_rva64_rax(0x3008)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, (-500000) & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3000)
            a.call_iat(iat["ExSetTimer"])
            # First set on fresh timer returns WasQueued == FALSE, but timer is armed; second set returns WasQueued == TRUE!
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, (-500000) & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3000)
            a.call_iat(iat["ExSetTimer"])
            a.cmp_eax_imm32(1)
            a.jz("no_wake_unlim_ok")
            a.mov_reg_imm64(RAX, 0xC0000B02)
            a.jmp_label("out")
            a.label("no_wake_unlim_ok")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExDeleteTimer"])
            a.cmp_eax_imm32(1)
            a.jz("del_active_true_ok")
            a.mov_reg_imm64(RAX, 0xC0000B09)
            a.jmp_label("out")
            a.label("del_active_true_ok")

            # Non-NO_WAKE timer (Attributes=0) MUST reject non-zero NoWakeTolerance!
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(2, "out")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, (-500000) & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3000)  # NoWakeTolerance == -1LL on non-NO_WAKE timer -> FALSE
            a.call_iat(iat["ExSetTimer"])
            a.test_rax_rax()
            a.jz("non_nowake_tol_rejected")
            a.mov_reg_imm64(RAX, 0xC0000B03)
            a.jmp_label("out")
            a.label("non_nowake_tol_rejected")
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExDeleteTimer"])

            # 3) KeQueryActiveGroupCount() == 1, KeQueryMaximumProcessorCountEx(0) == 6
            a.call_iat(iat["KeQueryActiveGroupCount"])
            a.cmp_eax_imm32(1)
            a.jz("grp_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000B04)
            a.jmp_label("out")
            a.label("grp_cnt_ok")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryMaximumProcessorCountEx"])
            a.cmp_eax_imm32(6)
            a.jz("max_proc_ok")
            a.mov_reg_imm64(RAX, 0xC0000B05)
            a.jmp_label("out")
            a.label("max_proc_ok")

            # 4) KeGetProcessorNumberFromIndex(3, &ProcNum[0x3020]) + KeQueryLogicalProcessorRelationship(&ProcNum, RelationCache=2)
            a.mov_reg_imm64(RCX, 3)
            a.lea_reg_rva(RDX, 0x3020)
            a.call_iat(iat["KeGetProcessorNumberFromIndex"])
            a.fail_if_nonzero_eax(3, "out")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3028)  # Length = 0 -> sizing probe
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 2)  # RelationCache
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["KeQueryLogicalProcessorRelationship"])
            a.cmp_eax_imm32(0xC0000004)
            a.jz("rel_size_probe_ok")
            a.mov_reg_imm64(RAX, 0xC0000B06)
            a.jmp_label("out")
            a.label("rel_size_probe_ok")

            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, 0x3100)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["KeQueryLogicalProcessorRelationship"])
            a.fail_if_nonzero_eax(4, "out")
            a.mov_rax_rva64(0x3128)  # CACHE_RELATIONSHIP.GroupMask.Mask at +0x28 == (1 << 3)
            a.cmp_eax_imm32(1 << 3)
            a.jz("rel_cache_mask_ok")
            a.mov_reg_imm64(RAX, 0xC0000B07)
            a.jmp_label("out")
            a.label("rel_cache_mask_ok")

            # 5) NtQuerySystemInformationEx(0x6B, &RelGroup[4], 4, &Buf[0x3200], 0x50, &RetLen[0x3030])
            a.mov_reg_imm64(RAX, 4)  # RelationGroup
            a.mov_rva64_rax(0x3038)
            a.mov_reg_imm64(RCX, 0x6B)
            a.lea_reg_rva(RDX, 0x3038)
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_rva(R9, 0x3200)
            a.mov_reg_imm64(RAX, 0x50)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3030)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["NtQuerySystemInformationEx"])
            a.fail_if_nonzero_eax(5, "out")
            a.mov_rax_rva64(0x3248)  # ActiveProcessorMask == 0x3F
            a.cmp_eax_imm32(0x3F)
            a.jz("sysinfo_ex_grp_ok")
            a.mov_reg_imm64(RAX, 0xC0000B08)
            a.jmp_label("out")
            a.label("sysinfo_ex_grp_ok")

            a.xor_reg_reg(RAX)
            a.label("out")
            a.add_rsp(0x48)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "6"])
            self.assertEqual(summary["driver_entry_status"], "0x0", json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
