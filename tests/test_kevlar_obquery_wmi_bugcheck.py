#!/usr/bin/env python3
"""Adversarial unit tests for ObQueryNameString, IoQueryFileDosDeviceName, NtGetNextProcess/Thread, IoWMI*, NtQuerySystemInformation(0x0B/0x4D), KeRegisterBugCheck*Callback, and __security_check_cookie."""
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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarObqueryWmiBugcheck(KevlarTestBase):
    def test_obqueryname_dosdevname_next_proc_thread_wmi_and_sysinfo_0b_4d(self) -> None:
        imports = [
            "IoCreateDevice",
            "IoDeleteDevice",
            "ObQueryNameString",
            "PsGetCurrentProcess",
            "PsLookupProcessByProcessId",
            "PsReferenceProcessFilePointer",
            "IoQueryFileDosDeviceName",
            "ExFreePoolWithTag",
            "ExAllocatePoolWithTag",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "PsProcessType",
            "PsThreadType",
            "NtGetNextProcess",
            "NtGetNextThread",
            "ZwClose",
            "IoWMIOpenBlock",
            "IoWMIQueryAllData",
            "NtQuerySystemInformation",
        ]

        data_init = bytearray(0x800)
        len_ndev, _ = _put_wstr(data_init, 0x040, "\\Device\\KevlarNameDev")
        len_alt, _ = _put_wstr(data_init, 0x090, "321456")
        # MSSmBios_RawSMBiosTables GUID {8F680850-A584-11D1-BF38-00A0C9062910}
        data_init[0x0C0:0x0D0] = struct.pack(
            "<IHH8B", 0x8F680850, 0xA584, 0x11D1, 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10
        )

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x68)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) ObQueryNameString on DriverObject, named _DEVICE_OBJECT, and unnamed _EPROCESS
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_imm64(R8, 0x100)
            a.lea_reg_rva(R9, 0x3300)
            a.call_iat(iat["ObQueryNameString"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3400)  # UNICODE_STRING.Length > 0
            a.emit(b"\x25\xFF\xFF\x00\x00")
            a.fail_if_zero(2, "epilog")

            _emit_init_us(a, 0x3310, 0x3040, len_ndev)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3310)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3320)  # &DevObj
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3320)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_imm64(R8, 0x100)
            a.lea_reg_rva(R9, 0x3300)
            a.call_iat(iat["ObQueryNameString"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3400)
            a.emit(b"\x25\xFF\xFF\x00\x00")
            a.cmp_eax_imm32(len_ndev)
            a.jz("dev_name_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000E61)
            a.jmp_label("epilog")
            a.label("dev_name_len_ok")

            # Unnamed _EPROCESS -> Length == 0, ReturnLength == 16
            a.call_iat(iat["PsGetCurrentProcess"])
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_imm64(R8, 0x100)
            a.lea_reg_rva(R9, 0x3300)
            a.call_iat(iat["ObQueryNameString"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3400)
            a.emit(b"\x25\xFF\xFF\x00\x00")
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_rax_rva64(0x3320)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            # 2) PsLookupProcessByProcessId(0x400) -> PsReferenceProcessFilePointer -> IoQueryFileDosDeviceName -> ends with "svchost.exe"
            a.mov_reg_imm64(RCX, 0x400)
            a.lea_reg_rva(RDX, 0x3328)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3328)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3330)  # &FileObj
            a.call_iat(iat["PsReferenceProcessFilePointer"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x3330)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3338)  # &ObjNameInfo
            a.call_iat(iat["IoQueryFileDosDeviceName"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3338)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x0F\xB7\x0B")  # movzx ecx, word ptr [rbx] (Length in bytes)
            a.emit(b"\x48\x8B\x53\x08")  # mov rdx, [rbx+8] (Buffer)
            a.emit(b"\x48\x8B\x44\x0A\xF8")  # mov rax, [rdx + rcx - 8]
            a.mov_reg_imm64(R8, int.from_bytes(".exe".encode("utf-16le"), "little"))
            a.cmp_rax_reg(R8)
            a.jz("dos_exe_ok")
            a.mov_reg_imm64(RAX, 0xC0000E62)
            a.jmp_label("epilog")
            a.label("dos_exe_ok")
            a.emit(b"\x48\x8B\x44\x0A\xF0")
            a.mov_reg_imm64(R8, int.from_bytes("host".encode("utf-16le"), "little"))
            a.cmp_rax_reg(R8)
            a.jz("dos_svchost_ok")
            a.mov_reg_imm64(RAX, 0xC0000E63)
            a.jmp_label("epilog")
            a.label("dos_svchost_ok")
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ExFreePoolWithTag"])

            # 3) Lookup synthetic PID 0x800, spawn live worker waiting on event, register ObRegisterCallbacks,
            #    and verify NtGetNextProcess (>= 3 procs) & NtGetNextThread (>= 2 System threads) + Ob callbacks
            a.mov_reg_imm64(RCX, 0x800)
            a.lea_reg_rva(RDX, 0x3340)
            a.call_iat(iat["PsLookupProcessByProcessId"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.lea_reg_rva(RCX, 0x3500)  # _KEVENT
            a.xor_reg_reg(RDX)  # NotificationEvent
            a.xor_reg_reg(R8)  # FALSE
            a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, 0x3348)  # &WorkerThrH
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "hold_worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3500)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_rax_rva64(iat["PsProcessType"])
            a.mov_rva64_rax(0x3580)
            a.mov_reg_imm64(RAX, 1)  # OB_OPERATION_HANDLE_CREATE
            a.mov_rva64_rax(0x3588)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x3590)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3598)

            a.mov_rax_rva64(iat["PsThreadType"])
            a.mov_rva64_rax(0x35A0)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x35A8)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x35B0)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x35B8)

            a.mov_reg_imm64(RAX, 0x00020100)  # Version=0x0100, OperationRegistrationCount=2
            a.mov_rva64_rax(0x3540)
            a.mov_reg_imm64(RAX, (len_alt & 0xFFFF) | (((len_alt + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3548)
            a.lea_reg_rva(RAX, 0x3090)
            a.mov_rva64_rax(0x3550)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3558)
            a.lea_reg_rva(RAX, 0x3580)
            a.mov_rva64_rax(0x3560)

            a.lea_reg_rva(RCX, 0x3540)
            a.lea_reg_rva(RDX, 0x3350)  # &ObRegHandle
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.xor_reg_reg(R13)  # CurProcH = NULL
            a.xor_reg_reg(R14)  # ProcCount = 0
            a.xor_reg_reg(R15)  # FirstSysProcH = NULL
            a.label("next_proc_loop")
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.mov_reg_imm64(R8, 0x200)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3358)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtGetNextProcess"])
            a.cmp_eax_imm32(0x8000001A)
            a.jz("next_proc_done")
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(0x3358)
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x4D\x85\xF6")  # test r14, r14
            a.jnz("not_first_proc")
            a.mov_reg_reg(R15, RAX)  # Save System process handle
            a.label("not_first_proc")
            a.emit(b"\x49\xFF\xC6")  # inc r14
            a.jmp_label("next_proc_loop")
            a.label("next_proc_done")
            a.emit(b"\x49\x83\xFE\x03")  # cmp r14, 3
            a.jae("proc_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000E64)
            a.jmp_label("epilog")
            a.label("proc_cnt_ok")

            a.xor_reg_reg(R13)  # CurThrH = NULL
            a.xor_reg_reg(R14)  # ThrCount = 0
            a.label("next_thr_loop")
            a.mov_reg_reg(RCX, R15)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 0x1FFFFF)
            a.mov_reg_imm64(R9, 0x200)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3360)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["NtGetNextThread"])
            a.cmp_eax_imm32(0x8000001A)
            a.jz("next_thr_done")
            a.fail_if_nonzero_eax(14, "epilog")
            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x49\xFF\xC6")  # inc r14
            a.jmp_label("next_thr_loop")
            a.label("next_thr_done")
            a.emit(b"\x49\x83\xFE\x02")  # cmp r14, 2
            a.jae("thr_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000E65)
            a.jmp_label("epilog")
            a.label("thr_cnt_ok")

            a.mov_rax_rva64(0x3368)
            a.emit(b"\x48\x83\xF8\x05")  # cmp rax, 5 (3 procs + 2 threads)
            a.jae("ob_next_fired_ok")
            a.mov_reg_imm64(RAX, 0xC0000E66)
            a.jmp_label("epilog")
            a.label("ob_next_fired_ok")

            a.mov_rax_rva64(0x3350)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObUnRegisterCallbacks"])
            a.lea_reg_rva(RCX, 0x3500)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])
            a.mov_rax_rva64(0x3348)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 4) IoWMIOpenBlock + two-pass IoWMIQueryAllData (0xC0000023 -> WNODE_ALL_DATA)
            a.lea_reg_rva(RCX, 0x30C0)  # MSSmBios_RawSMBiosTables GUID
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3370)  # &WmiObj
            a.call_iat(iat["IoWMIOpenBlock"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x3370)
            a.fail_if_zero(16, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3378)  # InOutSize = 0
            a.mov_rax_rva64(0x3370)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3378)
            a.xor_reg_reg(R8)
            a.call_iat(iat["IoWMIQueryAllData"])
            a.cmp_eax_imm32(0xC0000023)
            a.jz("wmi_size_probe_ok")
            a.mov_reg_imm64(RAX, 0xC0000E67)
            a.jmp_label("epilog")
            a.label("wmi_size_probe_ok")

            a.mov_rax_rva64(0x3378)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(R8, 0x576D6954)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(17, "epilog")
            a.mov_reg_reg(R13, RAX)  # WMI buffer

            a.mov_rax_rva64(0x3370)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3378)
            a.mov_reg_reg(R8, R13)
            a.call_iat(iat["IoWMIQueryAllData"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.emit(b"\x41\x8B\x45\x2C")  # mov eax, [r13+0x2C]
            a.cmp_eax_imm32(0x21)
            a.jz("wmi_flags_ok")
            a.mov_reg_imm64(RAX, 0xC0000E68)
            a.jmp_label("epilog")
            a.label("wmi_flags_ok")
            a.emit(b"\x41\x0F\xB7\x45\x41")  # movzx eax, word ptr [r13+0x41] -> 0x0503
            a.cmp_eax_imm32(0x0503)
            a.jz("wmi_smbios_ver_ok")
            a.mov_reg_imm64(RAX, 0xC0000E69)
            a.jmp_label("epilog")
            a.label("wmi_smbios_ver_ok")
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x576D6954)
            a.call_iat(iat["ExFreePoolWithTag"])

            # 5) NtQuerySystemInformation(0x0B) [under --diag] and (0x4D)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x20000)
            a.mov_reg_imm64(R8, 0x4D6F6451)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(19, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_imm64(RCX, 0x0B)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 0x20000)
            a.lea_reg_rva(R9, 0x3380)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(20, "epilog")

            a.emit(b"\x45\x8B\x75\x00")  # mov r14d, [r13] (NumberOfModules)
            a.emit(b"\x45\x85\xF6")  # test r14d, r14d
            a.jnz("mod0b_nonempty")
            a.mov_reg_imm64(RAX, 0xC0000E6A)
            a.jmp_label("epilog")
            a.label("mod0b_nonempty")

            a.mov_reg_reg(RBX, R13)
            a.emit(b"\x48\x83\xC3\x08")  # rbx = &Modules[0]
            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(R15)  # SawSelf0B = 0
            a.label("walk_0b_loop")
            a.emit(b"\x48\x8B\x43\x10")  # mov rax, [rbx+0x10] (ImageBase)
            a.emit(b"\x0F\xB7\x10")  # movzx edx, word ptr [rax] ("MZ" == 0x5A4D)
            a.emit(b"\x81\xFA\x4D\x5A\x00\x00")
            a.jz("mz_0b_ok")
            a.mov_reg_imm64(RAX, 0xC0000E6B)
            a.jmp_label("epilog")
            a.label("mz_0b_ok")
            a.mov_reg_imm64(RDX, 0xFFFFF80100000000)
            a.cmp_rax_reg(RDX)
            a.jnz("not_self_0b")
            a.mov_reg_imm64(R15, 1)
            a.label("not_self_0b")
            a.emit(b"\x48\x81\xC3\x28\x01\x00\x00")  # add rbx, 0x128
            a.emit(b"\x48\xFF\xC9")  # dec rcx
            a.jnz("walk_0b_loop")
            a.mov_reg_reg(RAX, R15)
            a.fail_if_zero(21, "epilog")

            a.mov_reg_imm64(RCX, 0x4D)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 0x20000)
            a.lea_reg_rva(R9, 0x3384)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(22, "epilog")

            a.mov_reg_reg(RBX, R13)
            a.xor_reg_reg(RCX)  # Count4D = 0
            a.xor_reg_reg(R15)  # SawSelf4D = 0
            a.label("walk_4d_loop")
            a.emit(b"\x0F\xB7\x03")  # movzx eax, word ptr [rbx] (NextOffset)
            a.emit(b"\x85\xC0")
            a.jz("walk_4d_done")
            a.cmp_eax_imm32(0x140)
            a.jz("stride_4d_ok")
            a.mov_reg_imm64(RAX, 0xC0000E6C)
            a.jmp_label("epilog")
            a.label("stride_4d_ok")
            a.emit(b"\x48\x8B\x43\x18")  # mov rax, [rbx+0x18] (BaseInfo.ImageBase)
            a.emit(b"\x0F\xB7\x10")  # movzx edx, word ptr [rax]
            a.emit(b"\x81\xFA\x4D\x5A\x00\x00")
            a.jz("mz_4d_ok")
            a.mov_reg_imm64(RAX, 0xC0000E6D)
            a.jmp_label("epilog")
            a.label("mz_4d_ok")
            a.mov_reg_imm64(RDX, 0xFFFFF80100000000)
            a.cmp_rax_reg(RDX)
            a.jnz("not_self_4d")
            a.mov_reg_imm64(R15, 1)
            a.label("not_self_4d")
            a.emit(b"\x48\xFF\xC1")  # inc rcx
            a.emit(b"\x48\x81\xC3\x40\x01\x00\x00")  # add rbx, 0x140
            a.jmp_label("walk_4d_loop")

            a.label("walk_4d_done")
            a.mov_reg_reg(RAX, RCX)
            a.cmp_rax_reg(R14)  # Count4D == NumberOfModules(0x0B)
            a.jz("count_4d_match_ok")
            a.mov_reg_imm64(RAX, 0xC0000E6E)
            a.jmp_label("epilog")
            a.label("count_4d_match_ok")
            a.mov_reg_reg(RAX, R15)
            a.fail_if_zero(23, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x4D6F6451)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x68)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("hold_worker_fn")
            a.sub_rsp(0x38)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x38)
            a.ret()

            a.label("ob_pre_cb")
            a.mov_rax_rva64(0x3368)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3368)
            a.xor_reg_reg(RAX)  # OB_PREOP_SUCCESS
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--diag"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_bugcheck_callbacks_primary_thread_and_security_cookie_validation(self) -> None:
        imports_a = [
            "__security_cookie",
            "__security_check_cookie",
            "KeRegisterBugCheckCallback",
            "KeDeregisterBugCheckCallback",
            "KeRegisterBugCheckReasonCallback",
            "KeBugCheckEx",
            "DbgPrint",
        ]
        data_a = bytearray(0x400)
        _put_astr(data_a, 0x040, "KevlarComp")
        _put_astr(data_a, 0x080, "BUGCHECK_CB1_RAN\n")
        _put_astr(data_a, 0x0C0, "BUGCHECK_REASON_CB_RAN\n")

        def build_bugcheck_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x48)

            a.mov_rax_rva64(iat["__security_cookie"])
            a.emit(b"\x48\x8B\x08")  # mov rcx, [rax]
            a.call_iat(iat["__security_check_cookie"])

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "bug_cb1")
            a.lea_reg_rva(R8, 0x3300)
            a.mov_reg_imm64(R9, 0x10)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeRegisterBugCheckCallback"])
            a.test_al_al()
            a.jnz("bc_reg1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E71)
            a.add_rsp(0x48)
            a.ret()
            a.label("bc_reg1_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "bug_cb1")
            a.lea_reg_rva(R8, 0x3300)
            a.mov_reg_imm64(R9, 0x10)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeRegisterBugCheckCallback"])
            a.test_al_al()
            a.jz("bc_dup_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000E72)
            a.add_rsp(0x48)
            a.ret()
            a.label("bc_dup_rejected_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["KeDeregisterBugCheckCallback"])
            a.test_al_al()
            a.jnz("bc_dereg_ok")
            a.mov_reg_imm64(RAX, 0xC0000E73)
            a.add_rsp(0x48)
            a.ret()
            a.label("bc_dereg_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_label(RDX, "bug_cb1")
            a.lea_reg_rva(R8, 0x3300)
            a.mov_reg_imm64(R9, 0x10)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeRegisterBugCheckCallback"])
            a.test_al_al()
            a.jnz("bc_rereg_ok")
            a.mov_reg_imm64(RAX, 0xC0000E74)
            a.add_rsp(0x48)
            a.ret()
            a.label("bc_rereg_ok")

            a.lea_reg_rva(RCX, 0x3280)
            a.lea_reg_label(RDX, "bug_reason_cb")
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3040)
            a.call_iat(iat["KeRegisterBugCheckReasonCallback"])
            a.test_al_al()
            a.jnz("bc_reason_reg_ok")
            a.mov_reg_imm64(RAX, 0xC0000E75)
            a.add_rsp(0x48)
            a.ret()
            a.label("bc_reason_reg_ok")

            a.mov_reg_imm64(RCX, 0xDEAD1234)
            a.mov_reg_imm64(RDX, 0x11)
            a.mov_reg_imm64(R8, 0x22)
            a.mov_reg_imm64(R9, 0x33)
            a.mov_reg_imm64(RAX, 0x44)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeBugCheckEx"])

            a.mov_reg_imm64(RAX, 0xC0000E76)
            a.add_rsp(0x48)
            a.ret()

            a.label("bug_cb1")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["DbgPrint"])
            a.add_rsp(0x28)
            a.ret()

            a.label("bug_reason_cb")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x30C0)
            a.call_iat(iat["DbgPrint"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_a = build_synthetic_sys(imports_a, build_bugcheck_code, data_blob=bytes(data_a))

        imports_b = ["__security_cookie", "__security_check_cookie"]

        def build_bad_cookie_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.mov_rax_rva64(iat["__security_cookie"])
            a.emit(b"\x48\x8B\x08")  # mov rcx, [rax]
            a.emit(b"\x48\x83\xF1\x01")  # xor rcx, 1
            a.call_iat(iat["__security_check_cookie"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_b = build_synthetic_sys(imports_b, build_bad_cookie_code)

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            dir_a = tpath / "bugcheck_ok"
            dir_a.mkdir()
            cp_a, sum_a = self.run_kevlar(dir_a, sys_a)
            self.assertEqual(cp_a.returncode, 1, cp_a.stdout[-2000:] + cp_a.stderr[-2000:])
            self.assertEqual(sum_a["stop_reason"], "bugcheck", json.dumps(sum_a, indent=2))
            self.assertIn("BUGCHECK_CB1_RAN", cp_a.stdout, cp_a.stdout[-2000:])
            self.assertIn("BUGCHECK_REASON_CB_RAN", cp_a.stdout, cp_a.stdout[-2000:])

            dir_b = tpath / "bad_cookie"
            dir_b.mkdir()
            cp_b, sum_b = self.run_kevlar(dir_b, sys_b)
            self.assertEqual(cp_b.returncode, 1, cp_b.stdout[-2000:] + cp_b.stderr[-2000:])
            self.assertEqual(sum_b["stop_reason"], "gs_buffer_overrun", json.dumps(sum_b, indent=2))
            self.assertFalse(sum_b["driver_entry_completed"], json.dumps(sum_b, indent=2))


if __name__ == "__main__":
    unittest.main()
