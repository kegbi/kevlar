#!/usr/bin/env python3
"""Integration tests for full snapshot persistence of threads, FltMgr, WFP, timers, NMI, and subsystem replay ops."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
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
        R10,
        R12,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        R8,
        R9,
        R10,
        R12,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]


DATA_RVA = 0x6000
DATA_SIZE = 0x4000


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _put_astr(buf: bytearray, off: int, text: str) -> None:
    raw = text.encode("ascii") + b"\x00"
    buf[off : off + len(raw)] = raw


def _emit_mov_rva64_label(a: Asm64, rva: int, lbl: str) -> None:
    a.lea_reg_label(RAX, lbl)
    a.mov_rva64_rax(rva)


def _emit_inc_rva64(a: Asm64, rva: int) -> None:
    a.mov_rax_rva64(rva)
    a.emit(b"\x48\xFF\xC0")
    a.mov_rva64_rax(rva)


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
    a.emit(b"\xC7\x00\x30\x00\x00\x00")
    a.emit(b"\x48\xC7\x40\x08\x00\x00\x00\x00")
    a.lea_reg_rva(R10, us_rva)
    a.emit(b"\x4C\x89\x50\x10")
    a.emit(b"\xC7\x40\x18" + struct.pack("<I", attrs))
    a.emit(b"\x48\xC7\x40\x20\x00\x00\x00\x00")
    a.emit(b"\x48\xC7\x40\x28\x00\x00\x00\x00")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSnapshotSubsystemsReplay(KevlarTestBase):
    def test_snapshot_thread_unload_and_cm_nmi_bound_timer_replay(self) -> None:
        imports = [
            "KeInitializeEvent",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "KeWaitForSingleObject",
            "ZwAlertThread",
            "ZwWaitForSingleObject",
            "ZwClose",
            "CmRegisterCallbackEx",
            "KeRegisterNmiCallback",
            "KeRegisterBoundCallback",
            "ExAllocateTimer",
            "ExSetTimer",
            "KeInitializeTimer",
            "KeInitializeDpc",
            "KeSetTimer",
            "DbgPrint",
        ]

        data = bytearray(0x600)
        alt_len = _put_wstr(data, 0x040, "325000")
        _put_astr(data, 0x080, "SUBSYSTEM_SNAPSHOT_REPLAY_OK\n")

        # Note: build_synthetic_sys maps .data at RVA 0x3000.
        base = 0x3000

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.sub_rsp(0x50)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # Set DriverObject->DriverUnload (+0x68)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")

            # Initialize unsignaled NotificationEvent at base+0x100
            a.lea_reg_rva(RCX, base + 0x100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            # Spawn worker thread waiting alertably on event; handle saved at base+0x120
            a.lea_reg_rva(RCX, base + 0x120)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Register CmRegisterCallbackEx
            _emit_init_us(a, base + 0x000, base + 0x040, alt_len)
            a.lea_reg_label(RCX, "cm_cb")
            a.lea_reg_rva(RDX, base + 0x000)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, base + 0x130)  # &Cookie
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Register NMI callback
            a.lea_reg_label(RCX, "nmi_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeRegisterNmiCallback"])
            a.fail_if_zero(3, "epilog")

            # Register Bound callback
            a.lea_reg_label(RCX, "bound_cb")
            a.call_iat(iat["KeRegisterBoundCallback"])
            a.fail_if_zero(4, "epilog")

            # Arm ExTimer (-6000s = -60000000000 100ns so virtual speed ratio doesn't fire before snapshot)
            a.lea_reg_label(RCX, "extimer_cb")
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ExAllocateTimer"])
            a.fail_if_zero(5, "epilog")
            a.mov_rva64_rax(base + 0x160)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, -60000000000 & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ExSetTimer"])

            # Arm KTIMER + KDPC (-6000s = -60000000000 100ns)
            a.lea_reg_rva(RCX, base + 0x200)
            a.call_iat(iat["KeInitializeTimer"])
            a.lea_reg_rva(RCX, base + 0x280)
            a.lea_reg_label(RDX, "kdpc_cb")
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeDpc"])
            a.lea_reg_rva(RCX, base + 0x200)
            a.mov_reg_imm64(RDX, -60000000000 & 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, base + 0x280)
            a.call_iat(iat["KeSetTimer"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R12)
            a.ret()

            # worker_fn: alertable wait on NotificationEvent
            a.label("worker_fn")
            a.sub_rsp(0x38)
            a.lea_reg_rva(RCX, base + 0x100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 1)  # Alertable = TRUE
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x38)
            a.ret()

            # cm_cb(Ctx=RCX, Class=RDX, Info=R8): block RegNtPreSetValueKey (1) when ValueName[0] == 'B'
            a.label("cm_cb")
            a.emit(b"\x83\xFA\x01")  # cmp edx, 1
            a.jnz("cm_allow")
            a.emit(b"\x4D\x85\xC0")  # test r8, r8
            a.jz("cm_allow")
            a.emit(b"\x49\x8B\x40\x08")  # mov rax, [r8+0x08] (ValueName PUNICODE_STRING)
            a.test_rax_rax()
            a.jz("cm_allow")
            a.emit(b"\x48\x8B\x40\x08")  # mov rax, [rax+0x08] (Buffer)
            a.test_rax_rax()
            a.jz("cm_allow")
            a.emit(b"\x0F\xB7\x00")  # movzx eax, word [rax]
            a.cmp_eax_imm32(0x42)  # 'B'
            a.jnz("cm_allow")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.ret()
            a.label("cm_allow")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("nmi_cb")
            _emit_inc_rva64(a, base + 0x140)
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            a.label("bound_cb")
            _emit_inc_rva64(a, base + 0x148)
            a.mov_reg_imm64(RAX, 1)
            a.ret()

            a.label("extimer_cb")
            _emit_inc_rva64(a, base + 0x150)
            a.ret()

            a.label("kdpc_cb")
            _emit_inc_rva64(a, base + 0x158)
            a.ret()

            a.label("driver_unload")
            a.sub_rsp(0x38)
            a.mov_rax_rva64(base + 0x120)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwAlertThread"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.mov_rax_rva64(base + 0x120)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.mov_rax_rva64(base + 0x120)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(base + 0x140)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(base + 0x148)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")
            a.mov_rax_rva64(base + 0x150)
            a.test_rax_rax()
            a.jz("unload_fail")
            a.mov_rax_rva64(base + 0x158)
            a.test_rax_rax()
            a.jz("unload_fail")

            a.lea_reg_rva(RCX, base + 0x080)
            a.call_iat(iat["DbgPrint"])
            a.label("unload_fail")
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_subsys_snap_") as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            cb_text = (snap_dir / "callbacks.tsv").read_text(encoding="utf-8")
            for tag in ("snap_thread\t", "cm\t", "nmi_cb\t", "bound_cb\t", "ex_timer\t", "ktimer\t"):
                self.assertIn(tag, cb_text, f"Missing {tag} in callbacks.tsv:\n{cb_text}")

            handles_text = (snap_dir / "handles.tsv").read_text(encoding="utf-8")
            self.assertEqual(handles_text.strip(), "", f"Raw Win32 thread handle leaked into handles.tsv:\n{handles_text}")

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "fire_cm_callback", "action": "set_value", "value_name": "BlockedVal"},
                            {"op": "fire_cm_callback", "action": "set_value", "value_name": "AllowedVal"},
                            {"op": "fire_nmi", "handled": False},
                            {"op": "fire_bound_callback"},
                            {"op": "tick_timers", "ms": 6100000, "wait_ms": 1500},
                            {"op": "flush_dpcs"},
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
                extra_args=["--load-snapshot", str(snap_dir), "--replay-ioctl", str(replay_path)],
            )
            self.assertEqual(sum_load["seh_count"], 0, json.dumps(sum_load, indent=2))
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            replays = sum_load.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 7, json.dumps(sum_load, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0xC0000022, replays[0])
            self.assertEqual(int(replays[1]["status"], 16), 0, replays[1])
            self.assertEqual(int(replays[2]["status"], 16), 0, replays[2])
            self.assertEqual(int(replays[2]["output_u32"], 16), 1, replays[2])
            self.assertEqual(int(replays[3]["status"], 16), 0, replays[3])
            self.assertEqual(int(replays[3]["output_u32"], 16), 1, replays[3])
            self.assertEqual(int(replays[4]["status"], 16), 0, replays[4])
            self.assertEqual(int(replays[5]["status"], 16), 0, replays[5])
            self.assertEqual(int(replays[6]["status"], 16), 0, replays[6])
            self.assertLess(replays[6]["elapsed_ms"], 3000.0, replays[6])
            self.assertIn("SUBSYSTEM_SNAPSHOT_REPLAY_OK", cp_load.stdout, cp_load.stdout[-2500:])

    def test_snapshot_flt_and_wfp_roundtrip_replay(self) -> None:
        imports = [
            ("fltmgr.sys", ["FltRegisterFilter", "FltStartFiltering", "FltCreateCommunicationPort"]),
            ("fwpkclnt.sys", ["FwpsCalloutRegister0"]),
        ]
        data = bytearray(DATA_SIZE)
        # FLT_REGISTRATION at +0x000 (0x70 bytes)
        struct.pack_into("<HHI", data, 0x000, 0x70, 0x0203, 0)
        # FLT_OPERATION_REGISTRATION[0] = IRP_MJ_CREATE (0), [1] = terminator (0x80) at +0x100
        struct.pack_into("<B", data, 0x100, 0x00)
        struct.pack_into("<B", data, 0x120, 0x80)
        port_len = _put_wstr(data, 0x180, "\\SnapTestPort")
        # GUID at +0x240
        data[0x240:0x250] = struct.pack("<IHH8s", 0x12345678, 0x1111, 0x2222, b"\x01\x02\x03\x04\x05\x06\x07\x08")

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.sub_rsp(0x50)
            a.mov_reg_reg(R12, RCX)

            # Link OperationRegistration (+0x10)
            a.lea_reg_rva(RAX, DATA_RVA + 0x100)
            a.mov_rva64_rax(DATA_RVA + 0x010)
            _emit_mov_rva64_label(a, DATA_RVA + 0x108, "pre_create")
            _emit_mov_rva64_label(a, DATA_RVA + 0x110, "post_create")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            a.call_iat(iat["fltmgr.sys!FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["fltmgr.sys!FltStartFiltering"])
            a.fail_if_nonzero_eax(2, "epilog")

            _emit_init_oa(a, DATA_RVA + 0x1C0, DATA_RVA + 0x1A0, DATA_RVA + 0x180, port_len)
            a.mov_rax_rva64(DATA_RVA + 0x200)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x208)
            a.lea_reg_rva(R8, DATA_RVA + 0x1C0)
            a.mov_reg_imm64(R9, 0x55AA)
            a.lea_reg_label(RAX, "connect_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "disconnect_cb")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_label(RAX, "message_cb")
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["fltmgr.sys!FltCreateCommunicationPort"])
            a.fail_if_nonzero_eax(3, "epilog")

            # Register WFP callout (v0)
            _emit_mov_rva64_label(a, DATA_RVA + 0x258, "classify_v0")
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x240)
            a.lea_reg_rva(R8, DATA_RVA + 0x280)
            a.call_iat(iat["fwpkclnt.sys!FwpsCalloutRegister0"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R12)
            a.ret()

            a.label("pre_create")
            _emit_inc_rva64(a, DATA_RVA + 0x300)
            a.xor_reg_reg(RAX)  # FLT_PREOP_SUCCESS_WITH_CALLBACK
            a.ret()

            a.label("post_create")
            _emit_inc_rva64(a, DATA_RVA + 0x308)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("connect_cb")
            a.emit(b"\x48\x8B\x44\x24\x28")  # ConnectionCookie*
            a.mov_reg_imm64(R10, 0xCAFE1234)
            a.emit(b"\x4C\x89\x10")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("disconnect_cb")
            _emit_inc_rva64(a, DATA_RVA + 0x310)
            a.ret()

            a.label("message_cb")
            a.emit(b"\x41\xC7\x01\x44\x33\x22\x11")  # mov dword [r9], 0x11223344
            a.emit(b"\x48\x8B\x44\x24\x30")  # *ReturnOutputBufferLength
            a.emit(b"\xC7\x00\x04\x00\x00\x00")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("classify_v0")
            a.emit(b"\x4C\x8B\x54\x24\x30")  # r10 = classifyOut
            a.emit(b"\x41\xC7\x02\x01\x10\x00\x00")  # FWP_ACTION_BLOCK (0x1001)
            a.ret()

        sys_bytes = build_multi_dll_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_fltwfp_snap_") as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            cb_text = (snap_dir / "callbacks.tsv").read_text(encoding="utf-8")
            for tag in ("flt\t", "flt_op\t", "flt_vol\t", "flt_inst\t", "flt_port\t", "wfp_callout\t"):
                self.assertIn(tag, cb_text, f"Missing {tag} in callbacks.tsv:\n{cb_text}")

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "fire_flt_op", "major": 0, "path": "\\Device\\HarddiskVolume3\\test.bin"},
                            {"op": "flt_connect_port", "port": "\\SnapTestPort"},
                            {"op": "flt_send_message", "port": "\\SnapTestPort", "in_hex": "deadbeef", "out_len": 16},
                            {"op": "flt_disconnect_port", "port": "\\SnapTestPort"},
                            {"op": "fire_wfp_classify", "callout_id": 1, "layer_id": 42, "in_hex": "aabbccdd"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            load_dir = tpath / "load_run"
            load_dir.mkdir()
            _, sum_load = self.run_kevlar(
                load_dir,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--replay-ioctl", str(replay_path)],
            )
            self.assertEqual(sum_load["seh_count"], 0, json.dumps(sum_load, indent=2))
            replays = sum_load.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 5, json.dumps(sum_load, indent=2))

            self.assertEqual(int(replays[0]["status"], 16), 0, replays[0])
            flt_info = int(replays[0]["information"])
            self.assertGreaterEqual((flt_info >> 32) & 0xFFFFFFFF, 1, replays[0])
            self.assertGreaterEqual((flt_info >> 16) & 0xFFFF, 1, replays[0])

            self.assertEqual(int(replays[1]["status"], 16), 0, replays[1])
            self.assertEqual(int(replays[2]["status"], 16), 0, replays[2])
            self.assertEqual(int(replays[2]["output_u32"], 16), 0x11223344, replays[2])
            self.assertEqual(int(replays[3]["status"], 16), 0, replays[3])
            self.assertEqual(int(replays[4]["status"], 16), 0, replays[4])
            self.assertEqual(int(replays[4]["output_u32"], 16), 0x1001, replays[4])


if __name__ == "__main__":
    unittest.main()
