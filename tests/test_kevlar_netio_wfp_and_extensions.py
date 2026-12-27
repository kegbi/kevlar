#!/usr/bin/env python3
"""Integration tests for NETIO start/stop & timer-wheel APIs, WFP dispatch setters,
kernel extension/shim/debug-filter/node-MDL exports, and replay WDF device refresh."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RCX, RDX, R8, R9, R10, R12, R13, R14, Asm64, KevlarTestBase
    from .test_kevlar_wdf_lifecycle_and_reg_notify import (
        DATA_RVA,
        DATA_SIZE,
        DRV_BASE,
        _call_wdf,
        _emit_bind_wdf,
        _emit_init_us,
        _expect_eax,
        _log_event,
        _read_event_log,
        build_multi_dll_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RCX, RDX, R8, R9, R10, R12, R13, R14, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_wdf_lifecycle_and_reg_notify import (  # type: ignore[no-redef]
        DATA_RVA,
        DATA_SIZE,
        DRV_BASE,
        _call_wdf,
        _emit_bind_wdf,
        _emit_init_us,
        _expect_eax,
        _log_event,
        _read_event_log,
        build_multi_dll_sys,
    )

EV_CREATE = 1
EV_CLEANUP = 2
EV_CLOSE = 3


def _emit_expect_rax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_ok_rax_{fail_code}_{len(a.buf)}"
    a.mov_reg_imm64(R10, expected)
    a.cmp_rax_reg(R10)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestNetioWfpAndExtensions(KevlarTestBase):
    def _assert_clean_entry(self, cp, summary: dict) -> None:
        self.assertEqual(
            int(summary["driver_entry_status"], 16),
            0,
            json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:],
        )
        self.assertEqual(summary.get("unimplemented_stubs", []), [], summary)

    def test_netio_start_stop_routines_and_timer_wheel(self) -> None:
        imports = [
            ("NETIO.SYS", [
                "RtlInvokeStartRoutines",
                "RtlInvokeStopRoutines",
                "RtlInitializeTimerWheel",
                "RtlCleanupTimerWheel",
            ]),
        ]
        data = bytearray(DATA_SIZE)
        # DATA+0x000: StateFlags (u64)
        # DATA+0x010: StopOrder count (u64)
        # DATA+0x018: StopOrder[0..1] (u64 each)
        # DATA+0x040: Start/Stop table (4 entries * 24 bytes = 96 bytes)
        # DATA+0x100: TimerWheel buffer (0x38 + (8 + 1) * 0x18 = 0x110 bytes)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # Entry 0: mask=0x1, start sets bit 0x1, stop clears bit 0x1 and appends 0x10
            a.label("start0")
            a.mov_rax_rva64(DATA_RVA + 0x000)
            a.emit(b"\x48\x83\xC8\x01")
            a.mov_rva64_rax(DATA_RVA + 0x000)
            a.xor_reg_reg(RAX); a.ret()

            a.label("stop0")
            a.mov_rax_rva64(DATA_RVA + 0x000)
            a.emit(b"\x48\x83\xE0\xFE")
            a.mov_rva64_rax(DATA_RVA + 0x000)
            a.mov_rax_rva64(DATA_RVA + 0x010)
            a.lea_reg_rva(R10, DATA_RVA + 0x018)
            a.emit(b"\x49\xC7\x04\xC2\x10\x00\x00\x00")  # mov qword [r10 + rax*8], 0x10
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x010)
            a.ret()

            # Entry 1: mask=0x2, start sets bit 0x2, stop clears bit 0x2 and appends 0x20
            a.label("start1")
            a.mov_rax_rva64(DATA_RVA + 0x000)
            a.emit(b"\x48\x83\xC8\x02")
            a.mov_rva64_rax(DATA_RVA + 0x000)
            a.xor_reg_reg(RAX); a.ret()

            a.label("stop1")
            a.mov_rax_rva64(DATA_RVA + 0x000)
            a.emit(b"\x48\x83\xE0\xFD")
            a.mov_rva64_rax(DATA_RVA + 0x000)
            a.mov_rax_rva64(DATA_RVA + 0x010)
            a.lea_reg_rva(R10, DATA_RVA + 0x018)
            a.emit(b"\x49\xC7\x04\xC2\x20\x00\x00\x00")  # mov qword [r10 + rax*8], 0x20
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x010)
            a.ret()

            # Entry 2: mask=0x4, fails with 0xC0000001
            a.label("start_fail")
            a.mov_reg_imm64(RAX, 0xC0000001)
            a.ret()

            entry = a.label("entry")
            a.sub_rsp(0x38)

            # Table: [mask=1 start0 stop0], [mask=2 start1 stop1], [mask=4 start_fail 0]
            base = DATA_RVA + 0x040
            a.mov_reg_imm64(RAX, 1); a.mov_rva64_rax(base + 0x00)
            a.lea_reg_label(RAX, "start0"); a.mov_rva64_rax(base + 0x08)
            a.lea_reg_label(RAX, "stop0"); a.mov_rva64_rax(base + 0x10)
            a.mov_reg_imm64(RAX, 2); a.mov_rva64_rax(base + 0x18)
            a.lea_reg_label(RAX, "start1"); a.mov_rva64_rax(base + 0x20)
            a.lea_reg_label(RAX, "stop1"); a.mov_rva64_rax(base + 0x28)
            a.mov_reg_imm64(RAX, 4); a.mov_rva64_rax(base + 0x30)
            a.lea_reg_label(RAX, "start_fail"); a.mov_rva64_rax(base + 0x38)
            a.xor_reg_reg(RAX); a.mov_rva64_rax(base + 0x40)

            # Invalid: null StateFlagsPtr -> 0xC000000D
            a.lea_reg_rva(RCX, base); a.mov_reg_imm64(RDX, 3); a.xor_reg_reg(R8)
            a.call_iat(iat["NETIO.SYS!RtlInvokeStartRoutines"])
            _expect_eax(a, 0xC000000D, 0xE101, "epilog")

            # Run 3 entries -> fails 0xC0000001 and rolls back in reverse order: stop1 (0x20) then stop0 (0x10)
            a.lea_reg_rva(RCX, base); a.mov_reg_imm64(RDX, 3); a.lea_reg_rva(R8, DATA_RVA + 0x000)
            a.call_iat(iat["NETIO.SYS!RtlInvokeStartRoutines"])
            _expect_eax(a, 0xC0000001, 0xE102, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x000); _emit_expect_rax(a, 0, 0xE103, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x010); _emit_expect_rax(a, 2, 0xE104, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x018); _emit_expect_rax(a, 0x20, 0xE105, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x020); _emit_expect_rax(a, 0x10, 0xE106, "epilog")

            # Explicit RtlInvokeStopRoutines when bit 0x2 is set calls only stop1
            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x010)
            a.mov_reg_imm64(RAX, 2); a.mov_rva64_rax(DATA_RVA + 0x000)
            a.lea_reg_rva(RCX, base); a.mov_reg_imm64(RDX, 3); a.lea_reg_rva(R8, DATA_RVA + 0x000)
            a.call_iat(iat["NETIO.SYS!RtlInvokeStopRoutines"])
            a.mov_rax_rva64(DATA_RVA + 0x010); _emit_expect_rax(a, 1, 0xE107, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x018); _emit_expect_rax(a, 0x20, 0xE108, "epilog")

            # TimerWheel invalid params -> 0xC000000D
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 8); a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9); a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["NETIO.SYS!RtlInitializeTimerWheel"])
            _expect_eax(a, 0xC000000D, 0xE110, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.mov_reg_imm64(RDX, 2); a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9); a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["NETIO.SYS!RtlInitializeTimerWheel"])
            _expect_eax(a, 0xC000000D, 0xE111, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.mov_reg_imm64(RDX, 8); a.xor_reg_reg(R8)
            a.xor_reg_reg(R9); a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["NETIO.SYS!RtlInitializeTimerWheel"])
            _expect_eax(a, 0xC000000D, 0xE112, "epilog")

            # Seed canary immediately past the 8-slot wheel (offset 0x38 + 8*0x18 = 0xF8)
            canary = 0xDEADBEEFCAFEBABE
            a.mov_reg_imm64(RAX, canary)
            a.mov_rva64_rax(DATA_RVA + 0x100 + 0x38 + 8 * 0x18)

            # Valid TimerWheel init (NumSlots=8, SlotShift=1) + cleanup
            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.mov_reg_imm64(RDX, 8); a.mov_reg_imm64(R8, 1)
            a.mov_reg_imm64(R9, 1); a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["NETIO.SYS!RtlInitializeTimerWheel"])
            _expect_eax(a, 0, 0xE113, "epilog")

            # Verify header (+0x18=NumSlots-1=7, +0x1A=1, +0x1C=1, +0x1E=1)
            a.lea_reg_rva(R10, DATA_RVA + 0x100)
            a.emit(b"\x41\x0F\xB7\x42\x18"); _expect_eax(a, 7, 0xE114, "epilog")
            a.emit(b"\x41\x0F\xB7\x42\x1A"); _expect_eax(a, 1, 0xE115, "epilog")
            a.emit(b"\x41\x0F\xB7\x42\x1C"); _expect_eax(a, 1, 0xE116, "epilog")
            a.emit(b"\x41\x0F\xB7\x42\x1E"); _expect_eax(a, 1, 0xE117, "epilog")

            # Verify bucket 0 (+0x38) and bucket 7 (+0x38 + 7*0x18 = +0xE0) are self-linked circular LIST_ENTRYs
            for idx, off in enumerate((0x38, 0x38 + 7 * 0x18)):
                self_va = DRV_BASE + DATA_RVA + 0x100 + off
                a.mov_rax_rva64(DATA_RVA + 0x100 + off)
                _emit_expect_rax(a, self_va, 0xE120 + idx * 2, "epilog")
                a.mov_rax_rva64(DATA_RVA + 0x100 + off + 8)
                _emit_expect_rax(a, self_va, 0xE121 + idx * 2, "epilog")

            # Verify canary past end of wheel (+0xF8) was not overwritten
            a.mov_rax_rva64(DATA_RVA + 0x100 + 0x38 + 8 * 0x18)
            _emit_expect_rax(a, canary, 0xE128, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.call_iat(iat["NETIO.SYS!RtlCleanupTimerWheel"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), build_multi_dll_sys(imports, build, bytes(data)), driver_name="netio_tw.sys")
            self._assert_clean_entry(cp, summary)

    def test_wfp_dispatch_tables_and_ntoskrnl_extensions(self) -> None:
        imports = [
            ("fwpkclnt.sys", [
                "FwppDPDispatchTableAndGlobalsSet0",
                "FwppEdpDispatchTableAndGlobalsSet0",
                "FwpsL2DispatchTableAndGlobalsSet0",
                "FwpsL2DispatchTableClear0",
            ]),
            ("ntoskrnl.exe", [
                "ExRegisterExtension",
                "ExUnregisterExtension",
                "DbgSetDebugFilterState",
                "KseRegisterShim",
                "MmAllocateNodePagesForMdlEx",
                "MmFreePagesFromMdl",
            ]),
        ]
        data = bytearray(DATA_SIZE)
        data[0x000:0x060] = bytes(range(0x60))

        def build(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12); a.sub_rsp(0x40)

            # WFP dispatch table setters + clear (valid + NULL safe)
            a.xor_reg_reg(RCX); a.call_iat(iat["fwpkclnt.sys!FwppDPDispatchTableAndGlobalsSet0"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.call_iat(iat["fwpkclnt.sys!FwppDPDispatchTableAndGlobalsSet0"])
            a.xor_reg_reg(RCX); a.call_iat(iat["fwpkclnt.sys!FwppEdpDispatchTableAndGlobalsSet0"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.call_iat(iat["fwpkclnt.sys!FwppEdpDispatchTableAndGlobalsSet0"])
            a.xor_reg_reg(RCX); a.call_iat(iat["fwpkclnt.sys!FwpsL2DispatchTableAndGlobalsSet0"])
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.call_iat(iat["fwpkclnt.sys!FwpsL2DispatchTableAndGlobalsSet0"])
            a.call_iat(iat["fwpkclnt.sys!FwpsL2DispatchTableClear0"])

            # ExRegisterExtension invalid params & version mismatch
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x10001); a.lea_reg_rva(R8, DATA_RVA + 0x120)
            a.call_iat(iat["ntoskrnl.exe!ExRegisterExtension"])
            _expect_eax(a, 0xC000000D, 0xE201, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x120)
            a.call_iat(iat["ntoskrnl.exe!ExRegisterExtension"])
            _expect_eax(a, 0xC0000059, 0xE202, "epilog")

            # Valid ExRegisterExtension -> non-null handle -> ExUnregisterExtension (twice safe)
            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.mov_reg_imm64(RDX, 0x10001); a.lea_reg_rva(R8, DATA_RVA + 0x120)
            a.call_iat(iat["ntoskrnl.exe!ExRegisterExtension"])
            _expect_eax(a, 0, 0xE203, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x100); a.fail_if_zero(0x204, "epilog")
            a.mov_reg_reg(RCX, RAX); a.call_iat(iat["ntoskrnl.exe!ExUnregisterExtension"])
            a.mov_rax_rva64(DATA_RVA + 0x100); a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ntoskrnl.exe!ExUnregisterExtension"])

            # DbgSetDebugFilterState -> STATUS_SUCCESS
            a.mov_reg_imm64(RCX, 0x78); a.mov_reg_imm64(RDX, 0xFFFFFFFF); a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["ntoskrnl.exe!DbgSetDebugFilterState"])
            _expect_eax(a, 0, 0xE205, "epilog")

            # KseRegisterShim: null -> 0xC000000D, valid -> 0
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["ntoskrnl.exe!KseRegisterShim"])
            _expect_eax(a, 0xC000000D, 0xE206, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x140); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["ntoskrnl.exe!KseRegisterShim"])
            _expect_eax(a, 0, 0xE207, "epilog")

            # MmAllocateNodePagesForMdlEx(0, ~0, 0, 0x2000, 1, 0, 5) -> non-null MDL -> MmFreePagesFromMdl
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x2000)
            a.mov_reg_imm64(RAX, 1); a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 5); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ntoskrnl.exe!MmAllocateNodePagesForMdlEx"])
            a.fail_if_zero(0x208, "epilog")
            a.mov_reg_reg(RCX, RAX); a.call_iat(iat["ntoskrnl.exe!MmFreePagesFromMdl"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40); a.pop_reg(R12); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), build_multi_dll_sys(imports, build, bytes(data)), driver_name="wfp_ext.sys")
            self._assert_clean_entry(cp, summary)

    def test_replay_refreshes_device_after_wdf_device_add(self) -> None:
        imports = [
            ("wdfldr.sys", ["WdfVersionBind"]),
        ]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IIQIIIIQQ", data, 0x000, 0x30, 0, 0, 1, 15, 0, 444, 0, 0)
        drv_name = "WdfReplayRefresh".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(drv_name)] = drv_name
        dev_name = "\\Device\\KevlarReplayFdo".encode("utf-16le") + b"\x00\x00"
        data[0x100 : 0x100 + len(dev_name)] = dev_name
        struct.pack_into("<IIQQII", data, 0x2C0, 0x20, 0, 0, 0, 0, 0x504E5057)
        struct.pack_into("<I", data, 0x340, 0x30)       # WDF_FILEOBJECT_CONFIG.Size

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # EvtDriverDeviceAdd(Driver, DeviceInit)
            a.label("cb_device_add")
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_reg(R13, RDX)
            a.mov_rva64_rax(DATA_RVA + 0x560)  # scratch
            a.lea_reg_rva(RAX, DATA_RVA + 0x518)
            a.emit(b"\x4C\x89\x28")  # [init_slot] = DeviceInit

            _emit_init_us(a, DATA_RVA + 0x200, DATA_RVA + 0x100, len("\\Device\\KevlarReplayFdo") * 2)
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitAssignNameTableIndex")

            a.lea_reg_rva(R10, DATA_RVA + 0x340)
            a.lea_reg_label(RAX, "cb_fo_create");  a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_label(RAX, "cb_fo_close");   a.emit(b"\x49\x89\x42\x10")
            a.lea_reg_label(RAX, "cb_fo_cleanup"); a.emit(b"\x49\x89\x42\x18")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_reg(R8, R10)
            a.xor_reg_reg(R9)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitSetFileObjectConfigTableIndex")

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x518)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, DATA_RVA + 0x510)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateTableIndex")
            a.add_rsp(0x38); a.pop_reg(R13); a.pop_reg(R12); a.ret()

            a.label("cb_fo_create")  # (dev, req, fo)
            a.push_reg(R14); a.sub_rsp(0x28)
            a.mov_reg_reg(R14, RDX)
            _log_event(a, DATA_RVA + 0x600, EV_CREATE, R8)
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R14); a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestCompleteTableIndex")
            a.add_rsp(0x28); a.pop_reg(R14); a.ret()

            a.label("cb_fo_cleanup")
            _log_event(a, DATA_RVA + 0x600, EV_CLEANUP, RCX)
            a.ret()

            a.label("cb_fo_close")
            _log_event(a, DATA_RVA + 0x600, EV_CLOSE, RCX)
            a.ret()

            entry = a.label("entry")
            a.sub_rsp(0x48)
            _emit_bind_wdf(a, iat, "epilog")
            a.lea_reg_label(RAX, "cb_device_add")
            a.lea_reg_rva(R10, DATA_RVA + 0x2C0)
            a.emit(b"\x49\x89\x42\x08")  # EvtDriverDeviceAdd
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0); a.mov_reg_imm64(R8, 0); a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R10)
            a.lea_reg_rva(RAX, DATA_RVA + 0x508); a.mov_rsp_off_reg(0x28, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverCreateTableIndex")
            _expect_eax(a, 0, 0xE301, "epilog")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            log_path = tdp / "refresh_events.bin"
            replay = tdp / "replay.json"
            replay.write_text(json.dumps([
                {"op": "fire_wdf_device_add"},
                {"op": "create"},
                {"op": "cleanup"},
                {"op": "close"},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x600, "size": 0x80, "out_file": str(log_path)},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(
                tdp,
                build_multi_dll_sys(imports, build, bytes(data)),
                extra_args=["--replay-ioctl", str(replay)],
                driver_name="wdf_replay_refresh.sys",
                timeout_sec=45,
            )
            self._assert_clean_entry(cp, summary)
            events = _read_event_log(log_path)
            ids = [e[0] for e in events]
            self.assertEqual(ids, [EV_CREATE, EV_CLEANUP, EV_CLOSE], f"events={events}\n{cp.stdout[-2500:]}")


if __name__ == "__main__":
    unittest.main()
