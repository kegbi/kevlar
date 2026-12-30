#!/usr/bin/env python3
"""Integration tests for LoadSnapshot thread-cursor preservation and set_caller_process/fire_ob_callback replay ops."""
from __future__ import annotations

import json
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _emit_create_device(a: Asm64, iat: dict[str, int], dev_us_rva: int, dev_out_rva: int, fail_step: int) -> None:
    a.lea_reg_rva(R8, dev_us_rva)
    a.xor_reg_reg(RDX)
    a.mov_reg_imm64(R9, 0x22)  # FILE_DEVICE_UNKNOWN
    a.xor_reg_reg(RAX)
    a.mov_rsp_off_reg(0x20, RAX)
    a.mov_rsp_off_reg(0x28, RAX)
    a.lea_reg_rva(RAX, dev_out_rva)
    a.mov_rsp_off_reg(0x30, RAX)
    a.call_iat(iat["IoCreateDevice"])
    a.fail_if_nonzero_eax(fail_step, "epilog")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSnapshotObReplay(KevlarTestBase):
    def test_snapshot_worker_stack_no_collision_on_replay(self) -> None:
        imports = [
            "IoCreateDevice",
            "IofCompleteRequest",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "KeWaitForSingleObject",
            "ObfDereferenceObject",
            "ZwClose",
            "KeSetSystemGroupAffinityThread",
            "KeRevertToUserGroupAffinityThread",
        ]

        data_init = bytearray(0x400)
        dev_len, dev_max = _put_wstr(data_init, 0x040, "\\Device\\SnapStackTest")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_reg_reg(RBX, RCX)  # RBX = DriverObject

            # Build UNICODE_STRING at .data+0x00
            a.mov_reg_imm64(RAX, (dev_len & 0xFFFF) | ((dev_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)

            a.mov_reg_reg(RCX, RBX)
            _emit_create_device(a, iat, 0x3000, 0x3100, 1)

            # Register IRP_MJ_CREATE (+0x70) and IRP_MJ_CLOSE (+0x80)
            a.lea_reg_label(RAX, "mj_create")
            a.emit(b"\x48\x89\x43\x70")  # mov [rbx+0x70], rax
            a.lea_reg_label(RAX, "mj_close")
            a.emit(b"\x48\x89\x83\x80\x00\x00\x00")  # mov [rbx+0x80], rax

            # Spawn a worker thread in DriverEntry so its stack/ETHREAD regions exist in the snapshot.
            a.lea_reg_rva(RCX, 0x3110)  # &ThreadHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3120)  # &ClientId
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3110)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3130)  # &ThreadObj
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3130)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3130)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3110)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_fn")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, 0xCAFEBABE)
            a.mov_rva64_rax(0x3140)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            # IRP_MJ_CREATE: uses stack-allocated GROUP_AFFINITY (0x10 bytes) and
            # poisons PreviousAffinity (0x10 bytes) to confirm overwrite to zero.
            a.label("mj_create")
            a.push_reg(RBX)
            a.sub_rsp(0x50)
            a.mov_reg_reg(RBX, RDX)  # RBX = Irp

            # GROUP_AFFINITY Aff at [rsp+0x20]: Mask = 1, Group = 0, Reserved = {0,0,0}
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)

            # Poison PreviousAffinity Prev at [rsp+0x30] with 0xFFFFFFFFFFFFFFFF
            a.mov_reg_imm64(RAX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)

            a.emit(b"\x48\x8D\x4C\x24\x20")  # lea rcx, [rsp+0x20]
            a.emit(b"\x48\x8D\x54\x24\x30")  # lea rdx, [rsp+0x30]
            a.call_iat(iat["KeSetSystemGroupAffinityThread"])

            # Verify PreviousAffinity was overwritten to {Mask=0, Group=0, Reserved=0}
            a.emit(b"\x48\x8B\x44\x24\x30")  # mov rax, [rsp+0x30]
            a.emit(b"\x48\x0B\x44\x24\x38")  # or rax, [rsp+0x38]
            a.test_rax_rax()
            a.jz("prev_zero_ok")

            a.mov_reg_imm64(RAX, 0xC0000D01)
            a.jmp_label("create_done")

            a.label("prev_zero_ok")
            a.emit(b"\x48\x8D\x4C\x24\x30")  # lea rcx, [rsp+0x30]
            a.call_iat(iat["KeRevertToUserGroupAffinityThread"])
            a.xor_reg_reg(RAX)

            a.label("create_done")
            a.emit(b"\x89\x43\x30")  # mov dword ptr [rbx+0x30], eax (IoStatus.Status)
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")  # IoStatus.Information = 0
            a.push_reg(RAX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.pop_reg(RAX)
            a.add_rsp(0x50)
            a.pop_reg(RBX)
            a.ret()

            a.label("mj_close")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.emit(b"\xC7\x43\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(
                save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)]
            )
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps({"ops": [{"op": "create"}, {"op": "create"}]}),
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
            self.assertEqual(len(replays), 2, json.dumps(sum_load, indent=2))
            for idx, entry in enumerate(replays):
                self.assertEqual(entry["op"], "create", json.dumps(replays, indent=2))
                self.assertEqual(int(entry["status"], 16), 0, f"create[{idx}]: {json.dumps(replays, indent=2)}")

            log_path = load_dir / "out" / "kevlar.log"
            if log_path.is_file():
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn("UC_ERR_MAP", log_text)

    def test_set_caller_process_and_fire_ob_callback_replay(self) -> None:
        imports = [
            "IoCreateDevice",
            "IofCompleteRequest",
            "IoGetCurrentProcess",
            "PsGetProcessId",
            "PsGetCurrentProcessId",
            "PsProcessType",
            "ObRegisterCallbacks",
        ]

        data_init = bytearray(0x400)
        dev_len, dev_max = _put_wstr(data_init, 0x040, "\\Device\\ObReplayTest")
        alt_len, alt_max = _put_wstr(data_init, 0x080, "321000")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_reg_reg(RBX, RCX)

            # DeviceName UNICODE_STRING at .data+0x00
            a.mov_reg_imm64(RAX, (dev_len & 0xFFFF) | ((dev_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)

            a.mov_reg_reg(RCX, RBX)
            _emit_create_device(a, iat, 0x3000, 0x3100, 1)

            a.lea_reg_label(RAX, "mj_create")
            a.emit(b"\x48\x89\x43\x70")  # IRP_MJ_CREATE

            # OB_OPERATION_REGISTRATION at .data+0x140 (0x20 bytes)
            a.mov_reg_imm64(RAX, 0)
            a.lea_reg_rva(RAX, iat["PsProcessType"])  # ObjectType = &PsProcessType
            a.mov_rva64_rax(0x3140)
            a.mov_reg_imm64(RAX, 3)  # OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE
            a.mov_rva64_rax(0x3148)
            a.lea_reg_label(RAX, "ob_pre_op")
            a.mov_rva64_rax(0x3150)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3158)

            # OB_CALLBACK_REGISTRATION at .data+0x110 (0x28 bytes)
            a.mov_reg_imm64(RAX, 0x00010100)  # Version=0x0100, OperationRegistrationCount=1
            a.mov_rva64_rax(0x3110)
            a.mov_reg_imm64(RAX, (alt_len & 0xFFFF) | ((alt_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3118)
            a.lea_reg_rva(RAX, 0x3080)  # Altitude.Buffer
            a.mov_rva64_rax(0x3120)
            a.xor_reg_reg(RAX)  # RegistrationContext
            a.mov_rva64_rax(0x3128)
            a.lea_reg_rva(RAX, 0x3140)  # OperationRegistration
            a.mov_rva64_rax(0x3130)

            a.lea_reg_rva(RCX, 0x3110)
            a.lea_reg_rva(RDX, 0x3160)  # &RegHandle
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            # IRP_MJ_CREATE: allow only if PsGetProcessId(IoGetCurrentProcess()) == 4920
            a.label("mj_create")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.call_iat(iat["IoGetCurrentProcess"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PsGetProcessId"])
            a.cmp_eax_imm32(4920)
            a.jz("pid_ok")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.jmp_label("create_done")
            a.label("pid_ok")
            a.xor_reg_reg(RAX)
            a.label("create_done")
            a.emit(b"\x89\x43\x30")  # IoStatus.Status
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.push_reg(RAX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.pop_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # ObPreOperation(RegistrationContext [RCX], PreInfo [RDX]):
            # strip 0x30 from DesiredAccess when PsGetCurrentProcessId() != 4.
            a.label("ob_pre_op")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.call_iat(iat["PsGetCurrentProcessId"])
            a.cmp_eax_imm32(4)
            a.jz("ob_allow_all")
            a.emit(b"\x48\x8B\x4B\x20")  # mov rcx, [rbx+0x20] (Parameters)
            a.emit(b"\x8B\x01")  # mov eax, [rcx] (DesiredAccess)
            a.emit(b"\x83\xE0\xCF")  # and eax, ~0x30
            a.emit(b"\x89\x01")  # mov [rcx], eax
            a.label("ob_allow_all")
            a.xor_reg_reg(RAX)  # OB_PREOP_SUCCESS
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(
                save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)]
            )
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))
            self.assertTrue((snap_dir / "callbacks.tsv").is_file(), "Snapshot missing callbacks.tsv")

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "create"},
                            {"op": "set_caller_process", "pid": 4920, "image_name": "client_app.exe"},
                            {"op": "create"},
                            {
                                "op": "fire_ob_callback",
                                "object_type": "process",
                                "operation": 1,
                                "pid": 4920,
                                "source_pid": 8888,
                                "desired_access": "0x1FFFFF",
                            },
                            {
                                "op": "fire_ob_callback",
                                "object_type": "process",
                                "operation": 1,
                                "pid": 4920,
                                "source_pid": 4,
                                "desired_access": "0x1FFFFF",
                            },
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

            self.assertEqual(replays[0]["op"], "create")
            self.assertEqual(int(replays[0]["status"], 16), 0xC0000022, json.dumps(replays, indent=2))

            self.assertEqual(replays[1]["op"], "set_caller_process")
            self.assertEqual(int(replays[1]["status"], 16), 0, json.dumps(replays, indent=2))

            self.assertEqual(replays[2]["op"], "create")
            self.assertEqual(int(replays[2]["status"], 16), 0, json.dumps(replays, indent=2))

            self.assertEqual(replays[3]["op"], "fire_ob_callback")
            self.assertEqual(int(replays[3]["status"], 16), 0, json.dumps(replays, indent=2))
            self.assertEqual(int(replays[3]["output_u32"], 16), 0x1FFFCF, json.dumps(replays, indent=2))

            self.assertEqual(replays[4]["op"], "fire_ob_callback")
            self.assertEqual(int(replays[4]["status"], 16), 0, json.dumps(replays, indent=2))
            self.assertEqual(int(replays[4]["output_u32"], 16), 0x1FFFFF, json.dumps(replays, indent=2))

    def test_fire_process_notify_custom_command_line(self) -> None:
        imports = ["PsSetCreateProcessNotifyRoutineEx"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_label(RCX, "proc_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
            a.add_rsp(0x28)
            a.ret()

            # proc_cb(Process=RCX, ProcessId=RDX, CreateInfo=R8):
            # veto with STATUS_ACCESS_DENIED (0xC0000022) if CommandLine contains L'!'.
            a.label("proc_cb")
            a.emit(b"\x4D\x85\xC0")  # test r8, r8
            a.jz("cb_done")
            a.emit(b"\x49\x8B\x40\x38")  # mov rax, [r8+0x38] (CommandLine PUNICODE_STRING)
            a.test_rax_rax()
            a.jz("cb_done")
            a.emit(b"\x48\x8B\x48\x08")  # mov rcx, [rax+0x08] (Buffer)
            a.emit(b"\x48\x85\xC9")  # test rcx, rcx
            a.jz("cb_done")
            a.label("scan_loop")
            a.emit(b"\x0F\xB7\x01")  # movzx eax, word ptr [rcx]
            a.emit(b"\x85\xC0")  # test eax, eax
            a.jz("cb_done")
            a.cmp_eax_imm32(0x21)  # L'!'
            a.jnz("scan_next")
            a.emit(b"\x41\xC7\x40\x40\x22\x00\x00\xC0")  # CreateInfo->CreationStatus = 0xC0000022
            a.ret()
            a.label("scan_next")
            a.emit(b"\x48\x83\xC1\x02")  # add rcx, 2
            a.jmp_label("scan_loop")
            a.label("cb_done")
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {
                                "op": "fire_process_notify",
                                "pid": 5100,
                                "parent_pid": 4,
                                "create": True,
                                "image_name": "\\??\\C:\\App\\tool.exe",
                            },
                            {
                                "op": "fire_process_notify",
                                "pid": 5101,
                                "parent_pid": 4,
                                "create": True,
                                "image_name": "\\??\\C:\\App\\tool.exe",
                                "command_line": "\"C:\\App\\tool.exe\" --flag=!",
                            },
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
            self.assertEqual(len(replays), 2, json.dumps(sum_load, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0, replays[0])
            self.assertEqual(int(replays[1]["status"], 16), 0xC0000022, replays[1])

    def test_ps_get_thread_teb_system_and_ioctl_replay(self) -> None:
        imports = [
            "IoCreateDevice",
            "IofCompleteRequest",
            "KeGetCurrentThread",
            "PsGetThreadTeb",
            "PsGetCurrentThreadTeb",
        ]
        data_init = bytearray(0x200)
        dev_len, dev_max = _put_wstr(data_init, 0x040, "\\Device\\TebProbeTest")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_reg_reg(RBX, RCX)

            # During DriverEntry (system thread), both TEB queries must return NULL.
            a.call_iat(iat["PsGetCurrentThreadTeb"])
            a.test_rax_rax()
            a.jz("sys_cur_teb_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("sys_cur_teb_ok")

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PsGetThreadTeb"])
            a.test_rax_rax()
            a.jz("sys_thr_teb_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("sys_thr_teb_ok")

            a.mov_reg_imm64(RAX, (dev_len & 0xFFFF) | ((dev_max & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)

            a.mov_reg_reg(RCX, RBX)
            _emit_create_device(a, iat, 0x3000, 0x3100, 1)

            a.lea_reg_label(RAX, "mj_ok")
            a.emit(b"\x48\x89\x43\x70")  # IRP_MJ_CREATE (+0x70)
            a.emit(b"\x48\x89\x83\x80\x00\x00\x00")  # IRP_MJ_CLOSE (+0x80)
            a.lea_reg_label(RAX, "mj_ioctl")
            a.emit(b"\x48\x89\x83\xE0\x00\x00\x00")  # IRP_MJ_DEVICE_CONTROL (+0xE0)

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("mj_ok")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RDX)
            a.emit(b"\xC7\x43\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            # IRP_MJ_DEVICE_CONTROL: verify non-null TEB, equality with PsGetCurrentThreadTeb(),
            # and NtTib.Self ([teb+0x30]) == teb.
            a.label("mj_ioctl")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.mov_reg_reg(RBX, RDX)

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PsGetThreadTeb"])
            a.emit(b"\x48\x89\x44\x24\x20")  # save teb1 at [rsp+0x20]
            a.test_rax_rax()
            a.jz("teb_null_fail")

            a.call_iat(iat["PsGetCurrentThreadTeb"])
            a.emit(b"\x48\x3B\x44\x24\x20")  # cmp rax, [rsp+0x20]
            a.jz("teb_match_ok")
            a.mov_reg_imm64(RAX, 0xC0000F22)
            a.jmp_label("ioctl_done")

            a.label("teb_match_ok")
            a.emit(b"\x48\x8B\x48\x30")      # mov rcx, [rax+0x30] (NtTib.Self)
            a.emit(b"\x48\x3B\x4C\x24\x20")  # cmp rcx, [rsp+0x20]
            a.jz("teb_self_ok")
            a.mov_reg_imm64(RAX, 0xC0000F23)
            a.jmp_label("ioctl_done")

            a.label("teb_null_fail")
            a.mov_reg_imm64(RAX, 0xC0000F21)
            a.jmp_label("ioctl_done")

            a.label("teb_self_ok")
            a.xor_reg_reg(RAX)

            a.label("ioctl_done")
            a.emit(b"\x89\x43\x30")
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.push_reg(RAX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.pop_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))
            self.assertEqual(sum_save["unimplemented_stubs"], [])

            replay_path = tpath / "replay.json"
            replay_path.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "create"},
                            {"op": "ioctl", "ioctl": "0x220004", "in_hex": "00000000", "out_len": 8},
                            {"op": "close"},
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
            self.assertEqual(len(replays), 3, json.dumps(sum_load, indent=2))
            self.assertEqual(int(replays[1]["status"], 16), 0, json.dumps(replays, indent=2))


if __name__ == "__main__":
    unittest.main()
