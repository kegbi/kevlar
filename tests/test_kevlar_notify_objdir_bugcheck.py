#!/usr/bin/env python3
"""Adversarial unit tests for Ps*NotifyRoutines, hermetic object directories/symlinks/named events, and DbgSetDebugPrintCallback."""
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


def _put_astr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("ascii") + b"\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 1


def _emit_init_us(a: Asm64, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)


def _emit_init_oa(
    a: Asm64,
    oa_rva: int,
    us_rva: int,
    wstr_rva: int,
    byte_len: int,
    attrs: int = 0x40,
    root_handle_rva: int | None = None,
) -> None:
    _emit_init_us(a, us_rva, wstr_rva, byte_len)
    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    if root_handle_rva is not None:
        a.mov_rax_rva64(root_handle_rva)
    else:
        a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, attrs)
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarNotifyObjdirBugcheck(KevlarTestBase):
    def test_process_thread_and_image_notify_callbacks_live_and_replay(self) -> None:
        imports = [
            "PsSetCreateProcessNotifyRoutine",
            "PsSetCreateProcessNotifyRoutineEx",
            "PsSetCreateThreadNotifyRoutine",
            "PsRemoveCreateThreadNotifyRoutine",
            "PsSetLoadImageNotifyRoutine",
            "PsRemoveLoadImageNotifyRoutine",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "KeWaitForSingleObject",
            "ObfDereferenceObject",
            "ZwClose",
            "DbgPrint",
        ]

        data_init = bytearray(0x600)
        _put_astr(data_init, 0x100, "NOTIFY_ALL_VERIFIED\n")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x58)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # Set DriverObject->DriverUnload (+0x68)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # mov [r12+0x68], rax

            # 1) Register all 4 notify routines
            a.lea_reg_label(RCX, "legacy_proc_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutine"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_label(RCX, "ex_proc_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_label(RCX, "thread_cb")
            a.call_iat(iat["PsSetCreateThreadNotifyRoutine"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.lea_reg_label(RCX, "image_cb")
            a.call_iat(iat["PsSetLoadImageNotifyRoutine"])
            a.fail_if_nonzero_eax(4, "epilog")

            # 2) Spawn a live worker via PsCreateSystemThread and wait for it to finish
            a.lea_reg_rva(RCX, 0x3200)  # &ThrHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3210)  # &ClientId (UniqueProcess, UniqueThread)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3200)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3220)  # &EthreadObj
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_rax_rva64(0x3220)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.mov_rax_rva64(0x3220)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3200)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Verify live thread_cb saw Create==TRUE ([0x3340]==1, [0x3348]==worker_tid) and Create==FALSE ([0x3350]==1)
            a.mov_rax_rva64(0x3340)
            a.cmp_eax_imm32(1)
            a.jz("thr_create_seen_ok")
            a.mov_reg_imm64(RAX, 0xC0000E41)
            a.jmp_label("epilog")
            a.label("thr_create_seen_ok")

            a.mov_rax_rva64(0x3350)
            a.cmp_eax_imm32(1)
            a.jz("thr_exit_seen_ok")
            a.mov_reg_imm64(RAX, 0xC0000E42)
            a.jmp_label("epilog")
            a.label("thr_exit_seen_ok")

            a.mov_rax_rva64(0x3218)  # Cid.UniqueThread
            a.mov_reg_reg(RBX, RAX)
            a.mov_rax_rva64(0x3348)
            a.cmp_rax_reg(RBX)
            a.jz("thr_tid_match_ok")
            a.mov_reg_imm64(RAX, 0xC0000E43)
            a.jmp_label("epilog")
            a.label("thr_tid_match_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker thread: PsTerminateSystemThread(0)
            a.label("worker_fn")
            a.sub_rsp(0x28)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            # Legacy Process Notify: void Cb(HANDLE ParentId [RCX], HANDLE ProcessId [RDX], BOOLEAN Create [R8B])
            a.label("legacy_proc_cb")
            a.emit(b"\x45\x84\xC0")  # test r8b, r8b
            a.jz("leg_exit")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3300)  # create_parent
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3308)  # create_pid
            a.ret()
            a.label("leg_exit")
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3310)  # exit_pid
            a.ret()

            # Ex Process Notify: void Cb(PEPROCESS Process [RCX], HANDLE ProcessId [RDX], PPS_CREATE_NOTIFY_INFO CreateInfo [R8])
            a.label("ex_proc_cb")
            a.emit(b"\x4D\x85\xC0")  # test r8, r8
            a.jz("ex_exit")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3318)  # create_eproc
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3320)  # create_pid
            a.emit(b"\x49\x8B\x00")  # mov rax, [r8] (CreateInfo->Size == 0x48)
            a.mov_rva64_rax(0x3328)
            a.ret()
            a.label("ex_exit")
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3330)  # ex_exit_pid
            a.ret()

            # Thread Notify: void Cb(HANDLE ProcessId [RCX], HANDLE ThreadId [RDX], BOOLEAN Create [R8B])
            a.label("thread_cb")
            a.emit(b"\x45\x84\xC0")
            a.jz("thr_cb_exit")
            a.mov_rax_rva64(0x3340)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3340)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3348)
            a.ret()
            a.label("thr_cb_exit")
            a.mov_rax_rva64(0x3350)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3350)
            a.ret()

            # Image Notify: void Cb(PUNICODE_STRING FullImageName [RCX], HANDLE ProcessId [RDX], PIMAGE_INFO ImageInfo [R8])
            a.label("image_cb")
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3360)  # img_pid
            a.emit(b"\x49\x8B\x40\x08")  # mov rax, [r8+8] (ImageInfo->ImageBase)
            a.mov_rva64_rax(0x3368)
            a.emit(b"\x49\x8B\x40\x18")  # mov rax, [r8+0x18] (ImageInfo->ImageSize on x64)
            a.mov_rva64_rax(0x3370)
            a.ret()

            # DriverUnload: verify replay callbacks fired + validate removal and double-removal status codes!
            a.label("driver_unload")
            a.sub_rsp(0x38)

            a.mov_rax_rva64(0x3308)
            a.cmp_eax_imm32(7788)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3310)
            a.cmp_eax_imm32(7788)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3318)
            a.test_rax_rax()
            a.jz("unload_fail")
            a.mov_rax_rva64(0x3320)
            a.cmp_eax_imm32(7788)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3328)
            a.cmp_eax_imm32(0x48)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3330)
            a.cmp_eax_imm32(7788)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3360)
            a.cmp_eax_imm32(7788)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3368)
            a.mov_reg_imm64(RCX, 0x00007FF812340000)
            a.cmp_rax_reg(RCX)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3370)
            a.cmp_eax_imm32(0x180000)
            a.jnz("unload_fail")

            # Remove all 4 + verify double-remove error codes (0xC000000D for Process*, 0xC000007A for Thread/Image)
            a.lea_reg_label(RCX, "legacy_proc_cb")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "legacy_proc_cb")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutine"])
            a.cmp_eax_imm32(0xC000000D)
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "ex_proc_cb")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "thread_cb")
            a.call_iat(iat["PsRemoveCreateThreadNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "thread_cb")
            a.call_iat(iat["PsRemoveCreateThreadNotifyRoutine"])
            a.cmp_eax_imm32(0xC000007A)
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "image_cb")
            a.call_iat(iat["PsRemoveLoadImageNotifyRoutine"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_label(RCX, "image_cb")
            a.call_iat(iat["PsRemoveLoadImageNotifyRoutine"])
            a.cmp_eax_imm32(0xC000007A)
            a.jnz("unload_fail")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["DbgPrint"])

            a.label("unload_fail")
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            replay_json = tpath / "replay_notify.json"
            replay_json.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "fire_process_notify", "pid": 7788, "parent_pid": 4, "create": True},
                            {
                                "op": "fire_image_notify",
                                "pid": 7788,
                                "image_base": "0x7ff812340000",
                                "image_size": "0x180000",
                                "image_name": "\\SystemRoot\\System32\\kernel32.dll",
                            },
                            {"op": "fire_process_notify", "pid": 7788, "parent_pid": 4, "create": False},
                            {"op": "unload"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(tpath, sys_bytes, extra_args=["--replay-ioctl", str(replay_json)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertTrue(summary["driver_unload_executed"], json.dumps(summary, indent=2))
            self.assertIn("NOTIFY_ALL_VERIFIED", cp.stdout, cp.stdout[-2000:])

    def test_hermetic_objdir_symlinks_named_events_and_dbgprint_callback(self) -> None:
        imports = [
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "IoDeleteSymbolicLink",
            "IoDeleteDevice",
            "NtOpenDirectoryObject",
            "NtQueryDirectoryObject",
            "ZwOpenSymbolicLinkObject",
            "ZwQuerySymbolicLinkObject",
            "IoCreateNotificationEvent",
            "NtOpenEvent",
            "ZwResetEvent",
            "ZwCreateEvent",
            "ZwClose",
            "DbgSetDebugPrintCallback",
            "DbgPrintEx",
        ]

        data_init = bytearray(0x700)
        len_dev_path, _ = _put_wstr(data_init, 0x040, "\\Device\\KevlarObjDev")
        len_sym_path, _ = _put_wstr(data_init, 0x080, "\\DosDevices\\KevlarObjSym")
        len_dir_dev, _ = _put_wstr(data_init, 0x0C0, "\\Device")
        len_dir_gbl, _ = _put_wstr(data_init, 0x0E0, "\\GLOBAL??")
        len_rel_sym, _ = _put_wstr(data_init, 0x100, "KevlarObjSym")
        len_bad_sym, _ = _put_wstr(data_init, 0x130, "\\??\\NonExistentHostSym_Kevlar")
        len_ev_name, _ = _put_wstr(data_init, 0x180, "\\BaseNamedObjects\\KevlarSyncEv")
        len_dev_short, _ = _put_wstr(data_init, 0x1D0, "KevlarObjDev")
        _put_astr(data_init, 0x200, "KVLR_DBG_PING")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) Create \Device\KevlarObjDev and \DosDevices\KevlarObjSym
            _emit_init_us(a, 0x3240, 0x3040, len_dev_path)
            _emit_init_us(a, 0x3250, 0x3080, len_sym_path)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3240)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3260)  # &DevObj
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_rva(RCX, 0x3250)
            a.lea_reg_rva(RDX, 0x3240)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(2, "epilog")

            # 2) Open \Device directory via NtOpenDirectoryObject and scan single-entry until KevlarObjDev is seen!
            _emit_init_oa(a, 0x3280, 0x32C0, 0x30C0, len_dir_dev)
            a.lea_reg_rva(RCX, 0x32D0)  # &DevDirH
            a.mov_reg_imm64(RDX, 0x0001)
            a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["NtOpenDirectoryObject"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x32D8)  # Context = 0
            a.mov_reg_imm64(R13, 1)  # RestartScan = TRUE on first iter
            a.xor_reg_reg(RBX)  # FoundKevlarObjDev = 0

            a.label("dir_scan_loop")
            a.mov_rax_rva64(0x32D0)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3400)  # Buffer (512 B)
            a.mov_reg_imm64(R8, 0x200)
            a.mov_reg_imm64(R9, 1)  # ReturnSingleEntry = TRUE
            a.mov_rsp_off_reg(0x20, R13)  # RestartScan
            a.lea_reg_rva(RAX, 0x32D8)  # &Context
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x32E0)  # &RetLen
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["NtQueryDirectoryObject"])
            a.xor_reg_reg(R13)  # RestartScan = FALSE after first
            a.cmp_eax_imm32(0x8000001A)  # STATUS_NO_MORE_ENTRIES
            a.jz("dir_scan_done")
            a.fail_if_nonzero_eax(4, "epilog")

            # Check if Entry->Name.Length == len_dev_short and first 8 bytes match L"Kevl"
            a.mov_rax_rva64(0x3400)
            a.emit(b"\x25\xFF\xFF\x00\x00")
            a.cmp_eax_imm32(len_dev_short)
            a.jnz("dir_scan_loop")
            a.mov_rax_rva64(0x3408)  # Name.Buffer (guest VA inside 0x3400..0x3600)
            a.emit(b"\x48\x8B\x00")  # first 4 wchar_t = L"Kevl"
            a.mov_reg_imm64(RCX, int.from_bytes("Kevl".encode("utf-16le"), "little"))
            a.cmp_rax_reg(RCX)
            a.jnz("dir_scan_loop")
            a.mov_reg_imm64(RBX, 1)
            a.jmp_label("dir_scan_loop")

            a.label("dir_scan_done")
            # Also verify ReturnSingleEntry=FALSE with small 256-byte buffer returns STATUS_MORE_ENTRIES (0x00000105)!
            a.mov_rax_rva64(0x32D0)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_imm64(R8, 0x100)
            a.xor_reg_reg(R9)  # ReturnSingleEntry = FALSE
            a.mov_reg_imm64(RAX, 1)  # RestartScan = TRUE
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x32D8)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x32E0)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["NtQueryDirectoryObject"])
            a.cmp_eax_imm32(0x00000105)
            a.jz("dir_more_entries_ok")
            a.mov_reg_imm64(RAX, 0xC0000E50)
            a.jmp_label("epilog")
            a.label("dir_more_entries_ok")

            a.mov_rax_rva64(0x32D0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(5, "epilog")

            # 3) Open \GLOBAL?? directory, then ZwOpenSymbolicLinkObject with RootDirectory=GlobalDirH + "KevlarObjSym"!
            _emit_init_oa(a, 0x3280, 0x32C0, 0x30E0, len_dir_gbl)
            a.lea_reg_rva(RCX, 0x32E8)  # &GlobalDirH
            a.mov_reg_imm64(RDX, 0x0001)
            a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["NtOpenDirectoryObject"])
            a.fail_if_nonzero_eax(6, "epilog")

            _emit_init_oa(a, 0x3280, 0x32C0, 0x3100, len_rel_sym, root_handle_rva=0x32E8)
            a.lea_reg_rva(RCX, 0x32F0)  # &SymLinkH
            a.mov_reg_imm64(RDX, 0x0001)
            a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ZwOpenSymbolicLinkObject"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.mov_reg_imm64(RAX, 0x01000000)  # Length=0, MaximumLength=0x100
            a.mov_rva64_rax(0x32F8)
            a.lea_reg_rva(RAX, 0x3500)
            a.mov_rva64_rax(0x3300)
            a.mov_rax_rva64(0x32F0)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x32F8)
            a.lea_reg_rva(R8, 0x3308)
            a.call_iat(iat["ZwQuerySymbolicLinkObject"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x32F8)
            a.emit(b"\x25\xFF\xFF\x00\x00")
            a.cmp_eax_imm32(len_dev_path)
            a.jz("sym_target_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000E51)
            a.jmp_label("epilog")
            a.label("sym_target_len_ok")

            a.mov_rax_rva64(0x32F0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.mov_rax_rva64(0x32E8)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Unknown symlink MUST return 0xC0000034 hermetically
            _emit_init_oa(a, 0x3280, 0x32C0, 0x3130, len_bad_sym)
            a.lea_reg_rva(RCX, 0x32F0)
            a.mov_reg_imm64(RDX, 0x0001)
            a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ZwOpenSymbolicLinkObject"])
            a.cmp_eax_imm32(0xC0000034)
            a.jz("sym_miss_ok")
            a.mov_reg_imm64(RAX, 0xC0000E52)
            a.jmp_label("epilog")
            a.label("sym_miss_ok")

            # 4) Named Events: IoCreateNotificationEvent -> NtOpenEvent -> ZwResetEvent -> ZwCreateEvent collision vs OBJ_OPENIF
            _emit_init_us(a, 0x32C0, 0x3180, len_ev_name)
            a.lea_reg_rva(RCX, 0x32C0)
            a.lea_reg_rva(RDX, 0x3310)  # &IoEvH
            a.call_iat(iat["IoCreateNotificationEvent"])
            a.fail_if_zero(9, "epilog")
            a.mov_reg_reg(R13, RAX)  # R13 = _KEVENT* (initially SignalState == 1)
            a.emit(b"\x41\x8B\x45\x04")  # mov eax, [r13+4] (Header.SignalState)
            a.cmp_eax_imm32(1)
            a.jz("io_ev_init_sig_ok")
            a.mov_reg_imm64(RAX, 0xC0000E53)
            a.jmp_label("epilog")
            a.label("io_ev_init_sig_ok")

            _emit_init_oa(a, 0x3280, 0x32C0, 0x3180, len_ev_name)
            a.lea_reg_rva(RCX, 0x3318)  # &OpenedEvH
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["NtOpenEvent"])
            a.fail_if_nonzero_eax(10, "epilog")

            # Reset through OpenedEvH -> must clear R13->Header.SignalState to 0!
            a.mov_rax_rva64(0x3318)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ZwResetEvent"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.emit(b"\x41\x8B\x45\x04")  # mov eax, [r13+4]
            a.fail_if_nonzero_eax(12, "epilog")

            # ZwCreateEvent on same name WITHOUT OBJ_OPENIF -> 0xC0000035 (STATUS_OBJECT_NAME_COLLISION)
            _emit_init_oa(a, 0x3280, 0x32C0, 0x3180, len_ev_name, attrs=0x40)
            a.lea_reg_rva(RCX, 0x3320)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3280)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["ZwCreateEvent"])
            a.cmp_eax_imm32(0xC0000035)
            a.jz("ev_collision_ok")
            a.mov_reg_imm64(RAX, 0xC0000E54)
            a.jmp_label("epilog")
            a.label("ev_collision_ok")

            # ZwCreateEvent WITH OBJ_OPENIF (0x40 | 0x80 = 0xC0) -> 0x40000000 (STATUS_OBJECT_NAME_EXISTS)
            _emit_init_oa(a, 0x3280, 0x32C0, 0x3180, len_ev_name, attrs=0xC0)
            a.lea_reg_rva(RCX, 0x3320)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3280)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["ZwCreateEvent"])
            a.cmp_eax_imm32(0x40000000)
            a.jz("ev_openif_ok")
            a.mov_reg_imm64(RAX, 0xC0000E55)
            a.jmp_label("epilog")
            a.label("ev_openif_ok")

            # 5) DbgSetDebugPrintCallback: enable -> DbgPrintEx(77, 3, "KVLR_DBG_PING") -> verify callback ran -> disable -> double-disable 0xC000000D
            a.lea_reg_label(RCX, "dbg_print_cb")
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["DbgSetDebugPrintCallback"])
            a.fail_if_nonzero_eax(13, "epilog")

            a.mov_reg_imm64(RCX, 77)
            a.mov_reg_imm64(RDX, 3)
            a.lea_reg_rva(R8, 0x3200)
            a.call_iat(iat["DbgPrintEx"])

            a.mov_rax_rva64(0x3330)
            a.cmp_eax_imm32(0x7703)
            a.jz("dbg_cb_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000E56)
            a.jmp_label("epilog")
            a.label("dbg_cb_ran_ok")

            a.lea_reg_label(RCX, "dbg_print_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["DbgSetDebugPrintCallback"])
            a.fail_if_nonzero_eax(14, "epilog")

            a.lea_reg_label(RCX, "dbg_print_cb")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["DbgSetDebugPrintCallback"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("dbg_cb_double_dis_ok")
            a.mov_reg_imm64(RAX, 0xC0000E57)
            a.jmp_label("epilog")
            a.label("dbg_cb_double_dis_ok")

            # Teardown symlink & device
            a.lea_reg_rva(RCX, 0x3250)
            a.call_iat(iat["IoDeleteSymbolicLink"])
            a.mov_rax_rva64(0x3260)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # PDEBUG_PRINT_CALLBACK: void Cb(PSTRING Output [RCX], ULONG ComponentId [EDX], ULONG Level [R8D])
            a.label("dbg_print_cb")
            a.emit(b"\x48\x8B\x41\x08")  # mov rax, [rcx+8] (Output->Buffer)
            a.emit(b"\x8B\x00")  # mov eax, [rax] ('RLVK' = 0x524C564B)
            a.cmp_eax_imm32(0x524C564B)
            a.jnz("dbg_cb_skip")
            a.emit(b"\x81\xFA\x4D\x00\x00\x00")  # cmp edx, 77
            a.jnz("dbg_cb_skip")
            a.emit(b"\x41\x83\xF8\x03")  # cmp r8d, 3
            a.jnz("dbg_cb_skip")
            a.mov_reg_imm64(RAX, 0x7703)
            a.mov_rva64_rax(0x3330)
            a.label("dbg_cb_skip")
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))



if __name__ == "__main__":
    unittest.main()
