#!/usr/bin/env python3
"""Integration tests for Iteration 8: Full FltMgr runtime and Cm* registry callbacks."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]

DATA_RVA = 0x6000
DATA_SIZE = 0x4000


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _emit_init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


def _emit_init_oa(a: Asm64, oa_rva: int, us_rva: int, str_rva: int, byte_len: int, attrs: int = 0x240) -> None:
    _emit_init_us(a, us_rva, str_rva, byte_len)
    a.lea_reg_rva(RAX, oa_rva)
    a.emit(b"\xC7\x00\x30\x00\x00\x00")  # Length = 48
    a.emit(b"\x48\xC7\x40\x08\x00\x00\x00\x00")  # RootDirectory = NULL
    a.lea_reg_rva(R10, us_rva)
    a.emit(b"\x4C\x89\x50\x10")  # ObjectName
    a.emit(b"\xC7\x40\x18" + struct.pack("<I", attrs))  # Attributes
    a.emit(b"\x48\xC7\x40\x20\x00\x00\x00\x00")
    a.emit(b"\x48\xC7\x40\x28\x00\x00\x00\x00")


def _emit_mov_rva64_imm(a: Asm64, rva: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rva64_rax(rva)


def _emit_mov_rva64_label(a: Asm64, rva: int, lbl: str) -> None:
    a.lea_reg_label(RAX, lbl)
    a.mov_rva64_rax(rva)


def _emit_inc_rva64(a: Asm64, rva: int) -> None:
    a.mov_rax_rva64(rva)
    a.emit(b"\x48\xFF\xC0")
    a.mov_rva64_rax(rva)


def _emit_expect_eax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_{code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _emit_store_rva64_from_reg(a: Asm64, rva: int, reg: int) -> None:
    a.lea_reg_rva(R10, rva)
    rex = 0x49 | (0x04 if reg >= 8 else 0)
    a.emit(bytes([rex, 0x89, ((reg & 7) << 3) | 0x02]))  # mov [r10], reg


def _emit_log_event(a: Asm64, log_rva: int, idx_rva: int, code: int) -> None:
    # Appends DWORD code to log_rva array and increments idx_rva.
    a.push_reg(R10)
    a.push_reg(R11)
    a.mov_rax_rva64(idx_rva)
    a.lea_reg_rva(R10, log_rva)
    a.emit(b"\x41\xC7\x04\x82" + struct.pack("<I", code & 0xFFFFFFFF))  # mov dword [r10+rax*4], code
    a.emit(b"\x48\xFF\xC0")
    a.mov_rva64_rax(idx_rva)
    a.pop_reg(R11)
    a.pop_reg(R10)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarFltMgrAndCmCallbacks(KevlarTestBase):
    def _assert_entry_ok(self, cp, summary: dict) -> None:
        self.assertEqual(int(summary["driver_entry_status"], 16), 0,
                         json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:])

    def test_flt_lifecycle_unregister_fix_and_do_not_attach(self) -> None:
        imports = [("fltmgr.sys", [
            "FltRegisterFilter", "FltStartFiltering", "FltUnregisterFilter",
        ])]
        data = bytearray(DATA_SIZE)
        # Filter 1 FLT_REGISTRATION @ 0x000 (0x70 bytes)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        # Filter 2 FLT_REGISTRATION @ 0x080 (0x70 bytes) - returns STATUS_FLT_DO_NOT_ATTACH
        struct.pack_into("<HHI", data, 0x080, 0x70, 0x0203, 0)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RCX)

            # Fill callbacks for Filter 1
            _emit_mov_rva64_label(a, DATA_RVA + 0x018, "unload_cb1")
            _emit_mov_rva64_label(a, DATA_RVA + 0x020, "setup_cb1")
            _emit_mov_rva64_label(a, DATA_RVA + 0x030, "td_start1")
            _emit_mov_rva64_label(a, DATA_RVA + 0x038, "td_comp1")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x100)  # &hFlt1
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Verify InstanceSetupCallback ran with Flags=1, DeviceType=8, FsType=2
            a.mov_rax_rva64(DATA_RVA + 0x200)
            _emit_expect_eax(a, 1, 3, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x208)
            _emit_expect_eax(a, 8, 4, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x210)
            _emit_expect_eax(a, 2, 5, "epilog")

            # FltUnregisterFilter MUST NOT call unload_cb1, MUST call td_start1 then td_comp1!
            a.mov_rax_rva64(DATA_RVA + 0x100)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltUnregisterFilter"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x220)  # unload_cb1 count == 0
            _emit_expect_eax(a, 0, 7, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x228)  # td_start1 count == 1
            _emit_expect_eax(a, 1, 8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x230)  # td_comp1 count == 1
            _emit_expect_eax(a, 1, 9, "epilog")
            # Verify order log: [0x1111, 0x2222, 0x3333]
            a.mov_rax_rva64(DATA_RVA + 0x300)
            _emit_expect_eax(a, 0x1111, 10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x304)
            _emit_expect_eax(a, 0x2222, 11, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308)
            _emit_expect_eax(a, 0x3333, 12, "epilog")

            # Filter 2: setup returns STATUS_FLT_DO_NOT_ATTACH (0xC01C000F) -> no teardown on unregister
            _emit_mov_rva64_label(a, DATA_RVA + 0x098, "unload_cb2")
            _emit_mov_rva64_label(a, DATA_RVA + 0x0A0, "setup_cb2")
            _emit_mov_rva64_label(a, DATA_RVA + 0x0B0, "td_start2")
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x080)
            a.lea_reg_rva(R8, DATA_RVA + 0x108)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x108)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(14, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x108)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltUnregisterFilter"])
            a.mov_rax_rva64(DATA_RVA + 0x240)  # td_start2 must NOT have run
            _emit_expect_eax(a, 0, 15, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(R12)
            a.ret()

            a.label("unload_cb1")
            _emit_inc_rva64(a, DATA_RVA + 0x220)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("setup_cb1")
            _emit_store_rva64_from_reg(a, DATA_RVA + 0x200, RDX)  # Flags
            _emit_store_rva64_from_reg(a, DATA_RVA + 0x208, R8)   # DeviceType
            _emit_store_rva64_from_reg(a, DATA_RVA + 0x210, R9)   # FsType
            _emit_log_event(a, DATA_RVA + 0x300, DATA_RVA + 0x380, 0x1111)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("td_start1")
            _emit_inc_rva64(a, DATA_RVA + 0x228)
            _emit_log_event(a, DATA_RVA + 0x300, DATA_RVA + 0x380, 0x2222)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("td_comp1")
            _emit_inc_rva64(a, DATA_RVA + 0x230)
            _emit_log_event(a, DATA_RVA + 0x300, DATA_RVA + 0x380, 0x3333)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("unload_cb2")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("setup_cb2")
            a.mov_reg_imm64(RAX, 0xC01C000F)
            a.ret()

            a.label("td_start2")
            _emit_inc_rva64(a, DATA_RVA + 0x240)
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self._assert_entry_ok(cp, summary)

    def test_flt_fire_op_preop_postop_and_complete(self) -> None:
        imports = [("fltmgr.sys", [
            "FltRegisterFilter", "FltStartFiltering",
            "FltSetCallbackDataDirty", "FltIsCallbackDataDirty", "FltClearCallbackDataDirty",
        ])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        # OpReg array @ 0x100 (stride 0x20, terminated by 0x80)
        data[0x100] = 0x00  # IRP_MJ_CREATE
        data[0x120] = 0x03  # IRP_MJ_READ
        data[0x140] = 0x80  # IRP_MJ_OPERATION_END

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RCX)
            _emit_mov_rva64_label(a, DATA_RVA + 0x010, "op_reg_unused")
            a.lea_reg_rva(RAX, DATA_RVA + 0x100)
            a.mov_rva64_rax(DATA_RVA + 0x010)
            _emit_mov_rva64_label(a, DATA_RVA + 0x108, "pre_create")
            _emit_mov_rva64_label(a, DATA_RVA + 0x110, "post_create")
            _emit_mov_rva64_label(a, DATA_RVA + 0x128, "pre_read")
            _emit_mov_rva64_label(a, DATA_RVA + 0x130, "post_read")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(R12)
            a.ret()

            a.label("op_reg_unused")
            a.ret()

            # pre_create(Cbd=RCX, Rel=RDX, CompCtx=R8)
            a.label("pre_create")
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x28)
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_reg(R13, R8)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltSetCallbackDataDirty"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltIsCallbackDataDirty"])
            a.test_al_al()
            a.jz("pre_create_done")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltClearCallbackDataDirty"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["FltIsCallbackDataDirty"])
            a.test_al_al()
            a.jnz("pre_create_done")
            a.mov_reg_imm64(RAX, 0x11223344)
            a.emit(b"\x49\x89\x45\x00")  # mov [r13], rax
            _emit_inc_rva64(a, DATA_RVA + 0x300)
            a.label("pre_create_done")
            a.xor_reg_reg(RAX)  # FLT_PREOP_SUCCESS_WITH_CALLBACK (0)
            a.add_rsp(0x28)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()

            # post_create(Cbd=RCX, Rel=RDX, CompCtx=R8, Flags=R9)
            a.label("post_create")
            a.mov_reg_reg(RAX, R8)
            a.cmp_eax_imm32(0x11223344)
            a.jnz("post_create_ret")
            a.emit(b"\xC7\x41\x18\x00\x00\x00\x00")  # IoStatus.Status = 0
            a.emit(b"\x48\xC7\x41\x20\x77\x00\x00\x00")  # Information = 0x77
            _emit_inc_rva64(a, DATA_RVA + 0x308)
            a.label("post_create_ret")
            a.xor_reg_reg(RAX)  # FLT_POSTOP_FINISHED_PROCESSING (0)
            a.ret()

            # pre_read: complete with STATUS_ACCESS_DENIED (0xC0000022)
            a.label("pre_read")
            a.emit(b"\xC7\x41\x18\x22\x00\x00\xC0")  # IoStatus.Status = 0xC0000022
            a.mov_reg_imm64(RAX, 4)  # FLT_PREOP_COMPLETE
            a.ret()

            a.label("post_read")
            a.emit(b"\xC7\x41\x18\x01\x00\x00\xC0")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            replay_file = tmp_path / "replay_flt.json"
            replay_file.write_text(json.dumps([
                {"op": "fire_flt_op", "major": 0, "minor": 0, "path": "\\Device\\HarddiskVolume3\\hello.txt"},
                {"op": "fire_flt_op", "major": 3, "minor": 0, "path": "\\Device\\HarddiskVolume3\\hello.txt"},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(tmp_path, sys_bytes, extra_args=["--replay-ioctl", str(replay_file)])
            self._assert_entry_ok(cp, summary)
            replays = summary.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 2, json.dumps(summary, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0, replays[0])
            info0 = int(replays[0]["information"])
            self.assertEqual((info0 >> 32) & 0xFFFF, 2, replays[0])
            self.assertEqual((info0 >> 16) & 0xFFFF, 1, replays[0])
            self.assertEqual(int(replays[1]["status"], 16), 0xC0000022, replays[1])
            info1 = int(replays[1]["information"])
            self.assertEqual((info1 >> 16) & 0xFFFF, 0, replays[1])  # Post MUST NOT run on PREOP_COMPLETE

    def test_flt_comm_port_roundtrip_and_disconnect(self) -> None:
        imports = [("fltmgr.sys", [
            "FltRegisterFilter", "FltCreateCommunicationPort",
            "FltSendMessage", "FltCloseCommunicationPort",
        ])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        port_len = _put_wstr(data, 0x100, "\\TestFltPort")

        def build_v2(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x50)
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")
            _emit_init_oa(a, DATA_RVA + 0x180, DATA_RVA + 0x160, DATA_RVA + 0x100, port_len)
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x208)
            a.lea_reg_rva(R8, DATA_RVA + 0x180)
            a.mov_reg_imm64(R9, 0x55AA)
            a.lea_reg_label(RAX, "connect_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "disconnect_cb")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_label(RAX, "message_cb")
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["FltCreateCommunicationPort"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x210)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["FltSendMessage"])
            _emit_expect_eax(a, 0xC0000037, 3, "epilog")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R12)
            a.ret()

            a.label("connect_cb")
            a.emit(b"\x48\x8B\x44\x24\x28")
            a.mov_reg_imm64(R10, 0xCAFEBABE)
            a.emit(b"\x4C\x89\x10")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("disconnect_cb")
            _emit_inc_rva64(a, DATA_RVA + 0x300)
            a.ret()

            a.label("message_cb")
            a.mov_reg_reg(RAX, RCX)
            a.cmp_eax_imm32(0xCAFEBABE)
            a.jnz("msg_fail")
            a.emit(b"\x41\xC7\x01\x44\x33\x22\x11")  # mov dword [r9], 0x11223344
            a.emit(b"\x48\x8B\x44\x24\x30")  # mov rax, [rsp+0x30] (*RetOutLen)
            a.emit(b"\xC7\x00\x04\x00\x00\x00")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("msg_fail")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build_v2, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            replay_file = tmp_path / "replay_port.json"
            replay_file.write_text(json.dumps([
                {"op": "flt_connect_port", "port": "\\TestFltPort", "in_hex": "01020304"},
                {"op": "flt_send_message", "port": "\\TestFltPort", "in_hex": "aabbccdd", "out_len": 16},
                {"op": "flt_disconnect_port", "port": "\\TestFltPort"},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(tmp_path, sys_bytes, extra_args=["--replay-ioctl", str(replay_file)])
            self._assert_entry_ok(cp, summary)
            replays = summary.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 3, json.dumps(summary, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0, replays[0])
            self.assertEqual(int(replays[1]["status"], 16), 0, replays[1])
            self.assertEqual(replays[1].get("output_head_hex"), "44332211", replays[1])
            self.assertEqual(int(replays[2]["status"], 16), 0, replays[2])

    def test_flt_refcounted_contexts_and_cleanup_callback(self) -> None:
        imports = [("fltmgr.sys", [
            "FltRegisterFilter", "FltStartFiltering", "FltEnumerateVolumes",
            "FltAllocateContext", "FltSetVolumeContext", "FltGetVolumeContext",
            "FltReferenceContext", "FltReleaseContext", "FltDeleteContext",
            "FltObjectDereference", "FltUnregisterFilter",
        ])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        # FLT_CONTEXT_REGISTRATION @ 0x100 (stride 0x38, end = 0xFFFF)
        struct.pack_into("<HHI", data, 0x100, 1, 0, 0)  # FLT_VOLUME_CONTEXT
        struct.pack_into("<QII", data, 0x110, 0x40, 0x78744356, 0)
        struct.pack_into("<H", data, 0x138, 0xFFFF)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RCX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x100)
            a.mov_rva64_rax(DATA_RVA + 0x008)  # ContextRegistration
            _emit_mov_rva64_label(a, DATA_RVA + 0x108, "ctx_cleanup")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x210)  # VolList
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_rva(R9, DATA_RVA + 0x230)
            a.call_iat(iat["FltEnumerateVolumes"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 1)  # FLT_VOLUME_CONTEXT
            a.mov_reg_imm64(R8, 0x40)
            a.mov_reg_imm64(R9, 0)
            a.lea_reg_rva(RAX, DATA_RVA + 0x240)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["FltAllocateContext"])
            a.fail_if_nonzero_eax(4, "epilog")

            # Set volume context
            a.mov_rax_rva64(DATA_RVA + 0x210)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 1)  # FLT_SET_CONTEXT_REPLACE_IF_EXISTS
            a.mov_rax_rva64(DATA_RVA + 0x240)
            a.mov_reg_reg(R8, RAX)
            a.xor_reg_reg(R9)
            a.call_iat(iat["FltSetVolumeContext"])
            a.fail_if_nonzero_eax(5, "epilog")

            # Get + Reference + Release -> cleanup must NOT have fired yet
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x210)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x248)
            a.call_iat(iat["FltGetVolumeContext"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x240)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltReleaseContext"])
            a.mov_rax_rva64(DATA_RVA + 0x248)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltReleaseContext"])
            a.mov_rax_rva64(DATA_RVA + 0x300)
            _emit_expect_eax(a, 0, 7, "epilog")  # still held by volume binding!

            # Delete context -> drops binding ref -> cleanup fires ONCE!
            a.mov_rax_rva64(DATA_RVA + 0x240)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltDeleteContext"])
            a.mov_rax_rva64(DATA_RVA + 0x300)
            _emit_expect_eax(a, 1, 8, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x210)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltObjectDereference"])
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltUnregisterFilter"])
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(R12)
            a.ret()

            a.label("ctx_cleanup")
            _emit_inc_rva64(a, DATA_RVA + 0x300)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self._assert_entry_ok(cp, summary)

    def test_flt_filename_io_workitem_and_volume_queries(self) -> None:
        imports = [("fltmgr.sys", [
            "FltRegisterFilter", "FltStartFiltering", "FltEnumerateVolumes",
            "FltGetVolumeProperties", "FltGetVolumeName", "FltGetDiskDeviceObject",
            "FltGetFilterInformation", "FltGetRoutineAddress",
            "FltCreateFileEx", "FltWriteFile", "FltReadFile", "FltClose",
            "FltGetFileNameInformationUnsafe", "FltParseFileNameInformation", "FltReleaseFileNameInformation",
            "FltAllocateGenericWorkItem", "FltQueueGenericWorkItem", "FltFreeGenericWorkItem",
        ])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        path_len = _put_wstr(data, 0x100, "\\??\\C:\\flt_it8_dir\\sample.bin")
        data[0x180:0x191] = b"FltSendMessage\x00\x00\x00"
        data[0x260:0x264] = b"KVL!"

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x90)
            a.mov_reg_reg(R12, RCX)

            a.lea_reg_rva(RCX, DATA_RVA + 0x180)
            a.call_iat(iat["FltGetRoutineAddress"])
            a.fail_if_zero(1, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x210)
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_rva(R9, DATA_RVA + 0x230)
            a.call_iat(iat["FltEnumerateVolumes"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x210)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x400)
            a.mov_reg_imm64(R8, 0x200)
            a.lea_reg_rva(R9, DATA_RVA + 0x234)
            a.call_iat(iat["FltGetVolumeProperties"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x210)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x238)
            a.call_iat(iat["FltGetDiskDeviceObject"])
            a.fail_if_nonzero_eax(6, "epilog")

            # FltCreateFileEx (FILE_OVERWRITE_IF = 5)
            _emit_init_oa(a, DATA_RVA + 0x340, DATA_RVA + 0x320, DATA_RVA + 0x100, path_len)
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, DATA_RVA + 0x240)  # &hFile
            a.lea_reg_rva(R9, DATA_RVA + 0x248)  # &FileObject
            a.mov_reg_imm64(RAX, 0xC0100080)     # GENERIC_READ|WRITE|SYNCHRONIZE
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x340)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x380)  # IoStatusBlock
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_reg_imm64(RAX, 5)  # FILE_OVERWRITE_IF
            a.mov_rsp_off_reg(0x50, RAX)
            a.mov_reg_imm64(RAX, 0x20)  # FILE_SYNCHRONOUS_IO_NONALERT
            a.mov_rsp_off_reg(0x58, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x60, RAX)
            a.mov_rsp_off_reg(0x68, RAX)
            a.mov_rsp_off_reg(0x70, RAX)
            a.call_iat(iat["FltCreateFileEx"])
            a.fail_if_nonzero_eax(7, "epilog")

            # FltGetFileNameInformationUnsafe + Parse + Release
            a.mov_rax_rva64(DATA_RVA + 0x248)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x101)
            a.lea_reg_rva(R9, DATA_RVA + 0x250)
            a.call_iat(iat["FltGetFileNameInformationUnsafe"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltParseFileNameInformation"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltReleaseFileNameInformation"])

            # FltWriteFile 4 bytes
            a.xor_reg_reg(RCX)
            a.mov_rax_rva64(DATA_RVA + 0x248)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x270)  # offset = 0
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, DATA_RVA + 0x260)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x278)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["FltWriteFile"])
            a.fail_if_nonzero_eax(10, "epilog")

            # FltReadFile 4 bytes back
            a.xor_reg_reg(RCX)
            a.mov_rax_rva64(DATA_RVA + 0x248)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x270)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, DATA_RVA + 0x268)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x27C)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["FltReadFile"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x268)
            _emit_expect_eax(a, 0x214C564B, 12, "epilog")  # "KVL!"

            a.mov_rax_rva64(DATA_RVA + 0x240)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltClose"])

            # Generic work item
            a.call_iat(iat["FltAllocateGenericWorkItem"])
            a.fail_if_zero(13, "epilog")
            a.mov_rva64_rax(DATA_RVA + 0x280)
            a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "wi_cb")
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0xABCD1234)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["FltQueueGenericWorkItem"])
            a.fail_if_nonzero_eax(14, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x288)
            _emit_expect_eax(a, 0xABCD1234, 15, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x280)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltFreeGenericWorkItem"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x90)
            a.pop_reg(R12)
            a.ret()

            a.label("wi_cb")
            _emit_store_rva64_from_reg(a, DATA_RVA + 0x288, R8)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            vfs_dir = tmp_path / "out" / "vfs" / "C" / "flt_it8_dir"
            vfs_dir.mkdir(parents=True, exist_ok=True)
            cp, summary = self.run_kevlar(tmp_path, sys_bytes)
            self._assert_entry_ok(cp, summary)

    def test_cm_altitude_ordering_pre_post_keyobj_and_bypass(self) -> None:
        imports = [("ntoskrnl.exe", [
            "CmRegisterCallbackEx", "CmUnRegisterCallback", "CmGetCallbackVersion",
            "CmCallbackGetKeyObjectIDEx", "CmCallbackReleaseKeyObjectIDEx",
            "CmSetCallbackObjectContext",
            "ZwCreateKey", "ZwOpenKeyEx", "ZwSetValueKey", "ZwQueryValueKey",
            "ZwDeleteValueKey", "ZwDeleteKey", "ZwClose",
        ])]
        data = bytearray(DATA_SIZE)
        alt_low_len = _put_wstr(data, 0x040, "100000")
        alt_high_len = _put_wstr(data, 0x080, "300000")
        key_len = _put_wstr(data, 0x0C0, "\\Registry\\Machine\\Software\\KevlarCmTest")
        val_bypass_len = _put_wstr(data, 0x140, "BypassVal")
        val_deny_len = _put_wstr(data, 0x180, "DenyVal")
        val_ok_len = _put_wstr(data, 0x1C0, "OkVal")
        struct.pack_into("<I", data, 0x200, 0x12345678)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x70)
            a.mov_reg_reg(R12, RCX)

            # CmGetCallbackVersion -> 1.1
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.lea_reg_rva(RDX, DATA_RVA + 0x214)
            a.call_iat(iat["CmGetCallbackVersion"])
            a.mov_rax_rva64(DATA_RVA + 0x210)
            _emit_expect_eax(a, 1, 1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x214)
            _emit_expect_eax(a, 1, 2, "epilog")

            # Register LOW altitude (100000) first, HIGH (300000) second -> HIGH must run first on Pre!
            _emit_init_us(a, DATA_RVA + 0x220, DATA_RVA + 0x040, alt_low_len)
            a.lea_reg_label(RCX, "cm_low")
            a.lea_reg_rva(RDX, DATA_RVA + 0x220)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x240)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(3, "epilog")

            _emit_init_us(a, DATA_RVA + 0x230, DATA_RVA + 0x080, alt_high_len)
            a.lea_reg_label(RCX, "cm_high")
            a.lea_reg_rva(RDX, DATA_RVA + 0x230)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x248)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(4, "epilog")

            # ZwCreateKey -> Pre 26 (high then low), Post 27 (low then high)
            _emit_init_oa(a, DATA_RVA + 0x300, DATA_RVA + 0x2E0, DATA_RVA + 0x0C0, key_len)
            a.lea_reg_rva(RCX, DATA_RVA + 0x250)  # &hKey
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, DATA_RVA + 0x300)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(5, "epilog")

            # Check altitude order on CreateKey: [0x2602, 0x2601, 0x2701, 0x2702]
            a.mov_rax_rva64(DATA_RVA + 0x600)
            _emit_expect_eax(a, 0x2602, 6, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x604)
            _emit_expect_eax(a, 0x2601, 7, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x608)
            _emit_expect_eax(a, 0x2701, 8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x60C)
            _emit_expect_eax(a, 0x2702, 9, "epilog")

            # ZwOpenKeyEx -> verifies RegNtPreOpenKeyEx == 28 (NOT 27!)
            a.lea_reg_rva(RCX, DATA_RVA + 0x258)
            a.mov_reg_imm64(RDX, 0x20019)
            a.lea_reg_rva(R8, DATA_RVA + 0x300)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ZwOpenKeyEx"])
            a.fail_if_nonzero_eax(10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x500)  # seen PreOpenKeyEx (28)
            _emit_expect_eax(a, 1, 11, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x258)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # ZwSetValueKey with Type=0xBEEF -> STATUS_CALLBACK_BYPASS (0xC0000503) short-circuits write!
            _emit_init_us(a, DATA_RVA + 0x360, DATA_RVA + 0x140, val_bypass_len)
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x360)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0xBEEF)
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(12, "epilog")

            # Query BypassVal -> must NOT exist (0xC0000034)!
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x360)
            a.mov_reg_imm64(R8, 2)  # KeyValuePartialInformation
            a.lea_reg_rva(R9, DATA_RVA + 0x400)
            a.mov_reg_imm64(RAX, 0x40)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x260)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            _emit_expect_eax(a, 0xC0000034, 13, "epilog")

            # ZwSetValueKey with Type=0xDEAD -> denied 0xC0000022
            _emit_init_us(a, DATA_RVA + 0x370, DATA_RVA + 0x180, val_deny_len)
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x370)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0xDEAD)
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            _emit_expect_eax(a, 0xC0000022, 14, "epilog")

            # ZwSetValueKey normal (Type=4) -> succeeds, verifies KeyObjectIDEx + SetCallbackObjectContext + CallContext
            _emit_init_us(a, DATA_RVA + 0x380, DATA_RVA + 0x1C0, val_ok_len)
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x380)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x510)  # CallContext matched in Post
            _emit_expect_eax(a, 1, 16, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x518)  # ObjectID non-zero
            a.fail_if_zero(17, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwDeleteKey"])
            a.mov_rax_rva64(DATA_RVA + 0x250)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(DATA_RVA + 0x240)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x248)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.fail_if_nonzero_eax(19, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(R12)
            a.ret()

            # cm_high(Ctx, NotifyClass=RDX, Info=R8)
            a.label("cm_high")
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.mov_reg_reg(R12, R8)
            a.mov_reg_reg(RAX, RDX)
            a.cmp_eax_imm32(26)  # PreCreateKeyEx
            a.jnz("h_chk27")
            _emit_log_event(a, DATA_RVA + 0x600, DATA_RVA + 0x680, 0x2602)
            a.jmp_label("h_ok")
            a.label("h_chk27")
            a.cmp_eax_imm32(27)  # PostCreateKeyEx
            a.jnz("h_chk28")
            _emit_log_event(a, DATA_RVA + 0x600, DATA_RVA + 0x680, 0x2702)
            a.jmp_label("h_ok")
            a.label("h_chk28")
            a.cmp_eax_imm32(28)  # PreOpenKeyEx (FIXED!)
            a.jnz("h_chk1")
            _emit_inc_rva64(a, DATA_RVA + 0x500)
            a.jmp_label("h_ok")
            a.label("h_chk1")
            a.cmp_eax_imm32(1)  # PreSetValueKey
            a.jnz("h_chk16")
            a.emit(b"\x41\x8B\x40\x14")  # mov eax, [r8+0x14] (Type)
            a.cmp_eax_imm32(0xBEEF)
            a.jnz("h_chk_dead")
            a.mov_reg_imm64(RAX, 0xC0000503)  # STATUS_CALLBACK_BYPASS
            a.jmp_label("h_ret")
            a.label("h_chk_dead")
            a.cmp_eax_imm32(0xDEAD)
            a.jnz("h_set_ctx")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.jmp_label("h_ret")
            a.label("h_set_ctx")
            # Store CallContext = 0x778899AA at [r12+0x28]
            a.mov_reg_imm64(RAX, 0x778899AA)
            a.emit(b"\x49\x89\x44\x24\x28")
            # Query KeyObjectIDEx
            a.lea_reg_rva(RCX, DATA_RVA + 0x248)
            a.emit(b"\x49\x8B\x14\x24")  # mov rdx, [r12] (Object)
            a.lea_reg_rva(R8, DATA_RVA + 0x518)
            a.lea_reg_rva(R9, DATA_RVA + 0x520)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["CmCallbackGetKeyObjectIDEx"])
            a.mov_rax_rva64(DATA_RVA + 0x520)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmCallbackReleaseKeyObjectIDEx"])
            # Set object context
            a.emit(b"\x49\x8B\x0C\x24")  # mov rcx, [r12]
            a.lea_reg_rva(RDX, DATA_RVA + 0x248)
            a.mov_reg_imm64(R8, 0x55667788)
            a.xor_reg_reg(R9)
            a.call_iat(iat["CmSetCallbackObjectContext"])
            a.jmp_label("h_ok")
            a.label("h_chk16")
            a.cmp_eax_imm32(16)  # PostSetValueKey
            a.jnz("h_ok")
            a.emit(b"\x49\x8B\x44\x24\x20")  # mov rax, [r12+0x20] (CallContext)
            a.cmp_eax_imm32(0x778899AA)
            a.jnz("h_ok")
            _emit_inc_rva64(a, DATA_RVA + 0x510)
            a.label("h_ok")
            a.xor_reg_reg(RAX)
            a.label("h_ret")
            a.add_rsp(0x38)
            a.pop_reg(R12)
            a.ret()

            # cm_low(Ctx, NotifyClass=RDX, Info=R8)
            a.label("cm_low")
            a.mov_reg_reg(RAX, RDX)
            a.cmp_eax_imm32(26)
            a.jnz("l_chk27")
            _emit_log_event(a, DATA_RVA + 0x600, DATA_RVA + 0x680, 0x2601)
            a.jmp_label("l_ok")
            a.label("l_chk27")
            a.cmp_eax_imm32(27)
            a.jnz("l_ok")
            _emit_log_event(a, DATA_RVA + 0x600, DATA_RVA + 0x680, 0x2701)
            a.label("l_ok")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self._assert_entry_ok(cp, summary)


if __name__ == "__main__":
    unittest.main()
