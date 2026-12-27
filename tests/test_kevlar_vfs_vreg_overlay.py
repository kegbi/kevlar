#!/usr/bin/env python3
"""Unit tests for hermetic file/section/device IOCTL routing and VReg COW overlay."""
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
        RSI,
        RDI,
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
        RSI,
        RDI,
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
    """Write NUL-terminated UTF-16LE string into `buf[off:]`, returning (byte_len_no_nul, total_bytes)."""
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _emit_init_oa(
    a: Asm64,
    oa_rva: int,
    us_rva: int,
    wstr_rva: int,
    byte_len: int,
    root_reg: int | None = None,
) -> None:
    """Initialize UNICODE_STRING at `us_rva` and OBJECT_ATTRIBUTES (48 B) at `oa_rva`."""
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)

    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    if root_reg is None:
        a.xor_reg_reg(RAX)
    else:
        a.mov_reg_reg(RAX, root_reg)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, 0x40)  # OBJ_CASE_INSENSITIVE
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarVfsVregOverlay(KevlarTestBase):
    def test_hermetic_file_flush_section_open_and_guest_device_ioctl_routing(self) -> None:
        imports = [
            "ZwOpenFile",
            "ZwCreateFile",
            "ZwFlushBuffersFile",
            "ZwDeviceIoControlFile",
            "ZwOpenSection",
            "ObOpenObjectByName",
            "ObReferenceObjectByHandle",
            "IoGetRelatedDeviceObject",
            "IoCreateDevice",
            "IoCreateSymbolicLink",
            "IoDeleteSymbolicLink",
            "IoDeleteDevice",
            "IofCompleteRequest",
            "ZwClose",
        ]

        data_init = bytearray(0x600)
        len_host_dll, _ = _put_wstr(data_init, 0x200, "\\SystemRoot\\System32\\ntdll.dll")
        len_vfs_file, _ = _put_wstr(data_init, 0x280, "\\??\\C:\\r5_flush_test.bin")
        len_known_dll, _ = _put_wstr(data_init, 0x300, "\\KnownDlls\\ntdll.dll")
        len_dev_name, _ = _put_wstr(data_init, 0x380, "\\Device\\R5LoopDev")
        len_sym_dos, _ = _put_wstr(data_init, 0x400, "\\DosDevices\\R5LoopDev")
        len_sym_qq, _ = _put_wstr(data_init, 0x480, "\\??\\r5loopdev")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x70)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) Open read-only host ntdll.dll -> ZwFlushBuffersFile MUST return STATUS_ACCESS_DENIED (0xC0000022)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3200, len_host_dll)
            a.lea_reg_rva(RCX, 0x3000)  # &hHost
            a.mov_reg_imm64(RDX, 0x80100000)  # GENERIC_READ | SYNCHRONIZE
            a.lea_reg_rva(R8, 0x3040)
            a.lea_reg_rva(R9, 0x3010)  # &iosb
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwOpenFile"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["ZwFlushBuffersFile"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("host_flush_blocked")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("host_flush_blocked")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 2) Create VFS file -> ZwFlushBuffersFile succeeds (0); ZwDeviceIoControlFile blocked (0xC0000010)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3280, len_vfs_file)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0xC0100000)
            a.lea_reg_rva(R8, 0x3040)
            a.lea_reg_rva(R9, 0x3010)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)  # FILE_CREATE
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["ZwFlushBuffersFile"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.cmp_eax_imm32(0xC0000010)
            a.jz("non_dev_ioctl_blocked")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("non_dev_ioctl_blocked")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 3) ZwOpenSection & ObOpenObjectByName with SECTION_MAP_WRITE (0x0002) on \KnownDlls\ntdll.dll -> 0xC0000022
            _emit_init_oa(a, 0x3040, 0x3030, 0x3300, len_known_dll)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x0002)
            a.lea_reg_rva(R8, 0x3040)
            a.call_iat(iat["ZwOpenSection"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("sec_write_blocked")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("sec_write_blocked")

            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x0002)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3000)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ObOpenObjectByName"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("ob_sec_write_blocked")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("ob_sec_write_blocked")

            # Read-only ZwOpenSection(SECTION_MAP_READ=4) on \KnownDlls\ntdll.dll succeeds!
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x0004)
            a.lea_reg_rva(R8, 0x3040)
            a.call_iat(iat["ZwOpenSection"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 4) Guest device creation + \DosDevices\ symlink + open via \??\r5loopdev + ZwDeviceIoControlFile round-trip!
            a.lea_reg_label(RAX, "mj_create")
            a.emit(b"\x49\x89\x44\x24\x70")  # DriverObject->MajorFunction[0]
            a.lea_reg_label(RAX, "mj_close")
            a.emit(b"\x49\x89\x84\x24" + struct.pack("<i", 0x80))  # MajorFunction[2]
            a.lea_reg_label(RAX, "mj_ioctl")
            a.emit(b"\x49\x89\x84\x24" + struct.pack("<i", 0xE0))  # MajorFunction[14]

            _emit_init_oa(a, 0x3040, 0x3030, 0x3380, len_dev_name)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3030)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3080)  # &CreatedDevObj
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(9, "epilog")

            # IoCreateSymbolicLink(\DosDevices\R5LoopDev, \Device\R5LoopDev)
            a.mov_reg_imm64(RAX, (len_sym_dos & 0xFFFF) | (((len_sym_dos + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3090)
            a.lea_reg_rva(RAX, 0x3400)
            a.mov_rva64_rax(0x3098)
            a.lea_reg_rva(RCX, 0x3090)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoCreateSymbolicLink"])
            a.fail_if_nonzero_eax(10, "epilog")

            # Open via \??\r5loopdev (case-insensitive + \??\ <-> \DosDevices\ alias!)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3480, len_sym_qq)
            a.lea_reg_rva(RCX, 0x30A0)  # &hGuestDev
            a.mov_reg_imm64(RDX, 0xC0100000)
            a.lea_reg_rva(R8, 0x3040)
            a.lea_reg_rva(R9, 0x3010)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)  # FILE_OPEN
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(11, "epilog")

            # ObReferenceObjectByHandle + IoGetRelatedDeviceObject == CreatedDevObj!
            a.mov_rax_rva64(0x30A0)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x30A8)  # &FileObj
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x30A8)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoGetRelatedDeviceObject"])
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3080 - (a.rva + 7)))
            a.cmp_rax_reg(RCX)
            a.jz("rel_dev_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("rel_dev_ok")

            # ZwDeviceIoControlFile(hGuestDev, ..., IOCTL=0x00222004, &inVal=0x1122334455667788, 8, &outVal, 8)
            a.mov_reg_imm64(RAX, 0x1122334455667788)
            a.mov_rva64_rax(0x30B0)
            a.mov_rax_rva64(0x30A0)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00222004)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x30B0)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x30B8)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.fail_if_nonzero_eax(14, "epilog")

            a.mov_rax_rva64(0x30B8)
            a.mov_reg_imm64(RCX, 0x1E2D3C4B5A697887)
            a.cmp_rax_reg(RCX)
            a.jz("ioctl_val_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("ioctl_val_ok")

            # Close guest device handle -> triggers IRP_MJ_CLOSE!
            a.mov_rax_rva64(0x30A0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.fail_if_nonzero_eax(16, "epilog")

            # Verify create_count ([0x30C0]) == 1 and close_count ([0x30C8]) == 1
            a.mov_rax_rva64(0x30C0)
            a.cmp_eax_imm32(1)
            a.jz("create_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("create_cnt_ok")
            a.mov_rax_rva64(0x30C8)
            a.cmp_eax_imm32(1)
            a.jz("close_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("close_cnt_ok")

            a.lea_reg_rva(RCX, 0x3090)
            a.call_iat(iat["IoDeleteSymbolicLink"])
            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # IRP_MJ_CREATE
            a.label("mj_create")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x30C0)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x30C0)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # IRP_MJ_CLOSE
            a.label("mj_close")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x30C8)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x30C8)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # IRP_MJ_DEVICE_CONTROL
            a.label("mj_ioctl")
            a.sub_rsp(0x28)
            a.emit(b"\x48\x8B\x42\x18")  # mov rax, [rdx+0x18] (SystemBuffer)
            a.emit(b"\x48\x8B\x08")      # mov rcx, [rax]
            a.mov_reg_imm64(R8, 0x0F0F0F0F0F0F0F0F)
            a.emit(b"\x4C\x31\xC1")      # xor rcx, r8
            a.emit(b"\x48\x89\x08")      # mov [rax], rcx
            a.emit(b"\xC7\x42\x30\x00\x00\x00\x00")          # Status = 0
            a.emit(b"\x48\xC7\x42\x38\x08\x00\x00\x00")      # Information = 8
            a.mov_reg_reg(RCX, RDX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_vreg_cow_overlay_enum_query_default_value_large_blob_and_rtl_wildcard(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "ZwOpenKey",
            "ZwCreateKey",
            "ZwSetValueKey",
            "ZwDeleteValueKey",
            "ZwDeleteKey",
            "ZwQueryKey",
            "ZwEnumerateKey",
            "ZwEnumerateValueKey",
            "RtlQueryRegistryValues",
            "ZwClose",
        ]

        data_init = bytearray(0x700)
        len_cv_key, _ = _put_wstr(data_init, 0x200, "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        len_big_val, _ = _put_wstr(data_init, 0x300, "R5BigBlob")
        len_del_val, _ = _put_wstr(data_init, 0x340, "CurrentBuildNumber")
        len_sub_keep, _ = _put_wstr(data_init, 0x380, "R5SubKeep")
        len_sub_del, _ = _put_wstr(data_init, 0x3C0, "R5SubDel")
        _put_wstr(data_init, 0x400, "")  # empty wide string for RtlQueryRegistryValues Path

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)

            # 1) Open existing host key CurrentVersion -> R12 = hCow (COW-tracked host handle!)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3200, len_cv_key)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x2001F)
            a.lea_reg_rva(R8, 0x3040)
            a.call_iat(iat["ZwOpenKey"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(R12, RAX)

            # 2) Allocate 0x4000 scratch -> R13; write 6000-byte (>4096!) binary value "R5BigBlob"
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x4000)
            a.mov_reg_imm64(R8, 0x47455235)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x41\xC6\x05\xAB")  # mov byte ptr [r13], 0xAB
            a.emit(b"\x41\xC6\x85" + struct.pack("<i", 5999) + b"\xEF")  # mov byte ptr [r13+5999], 0xEF

            a.mov_reg_imm64(RAX, (len_big_val & 0xFFFF) | (((len_big_val + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3030)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3038)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 3)  # REG_BINARY
            a.mov_rsp_off_reg(0x20, R13)
            a.mov_reg_imm64(RAX, 6000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(3, "epilog")

            # 3) Write default value (empty UNICODE_STRING {0,0,NULL}) = DWORD 0x778899AA
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3030)
            a.mov_rva64_rax(0x3038)
            a.mov_reg_imm64(RAX, 0x778899AA)
            a.mov_rva64_rax(0x3010)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)  # REG_DWORD
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(4, "epilog")

            # 4) Delete host value "CurrentBuildNumber" -> 0; second delete -> 0xC0000034!
            a.mov_reg_imm64(RAX, (len_del_val & 0xFFFF) | (((len_del_val + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3030)
            a.lea_reg_rva(RAX, 0x3340)
            a.mov_rva64_rax(0x3038)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["ZwDeleteValueKey"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["ZwDeleteValueKey"])
            a.cmp_eax_imm32(0xC0000034)
            a.jz("double_del_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("double_del_ok")

            # 5) Create child subkeys "R5SubKeep" and "R5SubDel" under hCow, then delete "R5SubDel" (.keydel)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3380, len_sub_keep, root_reg=R12)
            a.lea_reg_rva(RCX, 0x3018)
            a.mov_reg_imm64(RDX, 0x2001F)
            a.lea_reg_rva(R8, 0x3040)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            _emit_init_oa(a, 0x3040, 0x3030, 0x33C0, len_sub_del, root_reg=R12)
            a.lea_reg_rva(RCX, 0x3018)
            a.mov_reg_imm64(RDX, 0x2001F)
            a.lea_reg_rva(R8, 0x3040)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwDeleteKey"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 6) ZwQueryKey: (NULL, 128) -> 0xC0000005; KeyNodeInformation(1), KeyNameInformation(3), KeyFullInformation(2)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 128)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryKey"])
            a.cmp_eax_imm32(0xC0000005)
            a.jz("qk_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("qk_null_ok")

            for step_no, kcls in ((11, 1), (12, 3), (13, 2)):
                a.mov_reg_reg(RCX, R12)
                a.mov_reg_imm64(RDX, kcls)
                a.mov_reg_reg(R8, R13)
                a.mov_reg_imm64(R9, 0x400)
                a.lea_reg_rva(RAX, 0x3020)
                a.mov_rsp_off_reg(0x20, RAX)
                a.call_iat(iat["ZwQueryKey"])
                a.fail_if_nonzero_eax(step_no, "epilog")

            # KeyFullInformation MaxValueDataLen at [R13 + 0x28] must be >= 6000!
            a.emit(b"\x41\x8B\x45\x28")  # mov eax, [r13+0x28]
            a.cmp_eax_imm32(6000)
            a.jae("qk_maxlen_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label("qk_maxlen_ok")

            # 7) ZwEnumerateKey on hCow: must find "R5SubKeep" (18 B) and NEVER find deleted "R5SubDel" (16 B)!
            a.xor_reg_reg(R14)  # index
            a.xor_reg_reg(R15)  # found_keep flag
            a.label("enum_sub_loop")
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R14)
            a.xor_reg_reg(R8)  # KeyBasicInformation
            a.mov_reg_reg(R9, R13)
            a.mov_reg_imm64(RAX, 0x400)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwEnumerateKey"])
            a.cmp_eax_imm32(0x8000001A)
            a.jz("enum_sub_done")
            a.fail_if_nonzero_eax(15, "epilog")
            # Check if Name starts with L"R5Sub" (0x00350052 at +16 and 0x00750053 at +20)
            a.emit(b"\x41\x8B\x45\x10")
            a.cmp_eax_imm32(0x00350052)
            a.jnz("next_sub")
            a.emit(b"\x41\x8B\x45\x0C")  # NameLength
            a.cmp_eax_imm32(16)          # "R5SubDel" is 8 chars = 16 bytes -> MUST NOT APPEAR!
            a.jnz("chk_keep")
            a.mov_reg_imm64(RAX, 0xC0000F10)
            a.jmp_label("epilog")
            a.label("chk_keep")
            a.cmp_eax_imm32(18)          # "R5SubKeep" is 9 chars = 18 bytes
            a.jnz("next_sub")
            a.mov_reg_imm64(R15, 1)
            a.label("next_sub")
            a.emit(b"\x49\xFF\xC6")      # inc r14
            a.jmp_label("enum_sub_loop")
            a.label("enum_sub_done")
            a.mov_reg_reg(RAX, R15)
            a.fail_if_zero(17, "epilog")

            # 8) ZwEnumerateValueKey on hCow: (NULL, 128) -> 0xC0000005; then verify default value (NameLen==0),
            #    6000-byte blob (byte[5999]==0xEF), and >=5 total values (host + COW merged)!
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 128)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwEnumerateValueKey"])
            a.cmp_eax_imm32(0xC0000005)
            a.jz("evk_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("evk_null_ok")

            a.xor_reg_reg(R14)  # index
            a.xor_reg_reg(R15)  # bitmask: bit0 = default(NameLen==0), bit1 = 6000B blob
            a.label("enum_val_loop")
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R14)
            a.mov_reg_imm64(R8, 1)  # KeyValueFullInformation
            a.mov_reg_reg(R9, R13)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwEnumerateValueKey"])
            a.cmp_eax_imm32(0x8000001A)
            a.jz("enum_val_done")
            a.fail_if_nonzero_eax(19, "epilog")

            # Check NameLength at [R13+16]
            a.emit(b"\x41\x8B\x45\x10")
            a.emit(b"\x85\xC0")
            a.jnz("chk_not_literal_default")
            # Default value! Verify Data == 0x778899AA at [R13 + DataOffset]
            a.emit(b"\x41\x8B\x4D\x08")  # mov ecx, [r13+8] (DataOffset)
            a.emit(b"\x41\x8B\x04\x0D" if False else b"\x49\x01\xCD\x41\x8B\x45\x00\x49\x29\xCD")
            a.cmp_eax_imm32(0x778899AA)
            a.jnz("next_val")
            a.emit(b"\x49\x83\xCF\x01")  # or r15, 1
            a.jmp_label("next_val")

            a.label("chk_not_literal_default")
            # Ensure literal "(Default)" (18 bytes starting with '(\0D\0' = 0x00440028) is NEVER returned!
            a.cmp_eax_imm32(18)
            a.jnz("chk_6000_blob")
            a.emit(b"\x41\x8B\x45\x14")
            a.cmp_eax_imm32(0x00440028)
            a.jnz("chk_6000_blob")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")

            a.label("chk_6000_blob")
            a.emit(b"\x41\x8B\x45\x0C")  # DataLength at [R13+12]
            a.cmp_eax_imm32(6000)
            a.jnz("next_val")
            a.emit(b"\x41\x8B\x4D\x08")  # DataOffset
            a.emit(b"\x49\x8D\x04\x0D" if False else b"\x4C\x89\xE8\x48\x01\xC8")  # rax = r13 + rcx
            a.emit(b"\x0F\xB6\x80" + struct.pack("<i", 5999))  # movzx eax, byte ptr [rax+5999]
            a.cmp_eax_imm32(0xEF)
            a.jnz("next_val")
            a.emit(b"\x49\x83\xCF\x02")  # or r15, 2

            a.label("next_val")
            a.emit(b"\x49\xFF\xC6")
            a.jmp_label("enum_val_loop")
            a.label("enum_val_done")

            # Verify bit0 | bit1 == 3 AND total enumerated values R14 >= 5!
            a.mov_reg_reg(RAX, R15)
            a.cmp_eax_imm32(3)
            a.jz("val_bits_ok")
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label("val_bits_ok")
            a.mov_reg_reg(RAX, R14)
            a.cmp_eax_imm32(5)
            a.jae("val_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000F16)
            a.jmp_label("epilog")
            a.label("val_cnt_ok")

            # 9) RtlQueryRegistryValues(RTL_REGISTRY_WINDOWS_NT=3, L"", QueryTable(Name==NULL), &ctx, NULL)
            # Each RTL_QUERY_REGISTRY_TABLE entry is 56 bytes (0x38); build 2 entries (112 B) at .data+0x3500
            a.lea_reg_label(RAX, "rtl_wildcard_cb")
            a.mov_rva64_rax(0x3500)  # Entry[0].QueryRoutine (Name=0, Flags=0 -> wildcard!)
            a.mov_reg_imm64(RCX, 3)  # RTL_REGISTRY_WINDOWS_NT (CurrentVersion!)
            a.lea_reg_rva(RDX, 0x3400)  # L""
            a.lea_reg_rva(R8, 0x3500)
            a.lea_reg_rva(R9, 0x35B0)   # Context: [0x35B0] = count, [0x35B8] = mask
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["RtlQueryRegistryValues"])
            a.fail_if_nonzero_eax(23, "epilog")

            a.mov_rax_rva64(0x35B0)
            a.cmp_eax_imm32(5)
            a.jae("rtl_cnt_ok")
            a.mov_reg_imm64(RAX, 0xC0000F18)
            a.jmp_label("epilog")
            a.label("rtl_cnt_ok")
            a.mov_rax_rva64(0x35B8)
            a.cmp_eax_imm32(3)
            a.jz("rtl_mask_ok")
            a.mov_reg_imm64(RAX, 0xC0000F19)
            a.jmp_label("epilog")
            a.label("rtl_mask_ok")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x47455235)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # QueryRoutine(ValueName=RCX, ValueType=RDX, ValueData=R8, ValueLength=R9, Context=[rsp+0x28], EntryContext=[rsp+0x30])
            a.label("rtl_wildcard_cb")
            a.mov_rax_rva64(0x35B0)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x35B0)
            # Check ValueName[0] == L'\0' (default value normalized from (Default).regval!)
            a.emit(b"\x0F\xB7\x01")  # movzx eax, word ptr [rcx]
            a.emit(b"\x85\xC0")
            a.jnz("rtl_cb_chk_big")
            a.mov_rax_rva64(0x35B8)
            a.emit(b"\x48\x83\xC8\x01")
            a.mov_rva64_rax(0x35B8)
            a.label("rtl_cb_chk_big")
            a.mov_reg_reg(RAX, R9)
            a.cmp_eax_imm32(6000)
            a.jnz("rtl_cb_done")
            a.mov_rax_rva64(0x35B8)
            a.emit(b"\x48\x83\xC8\x02")
            a.mov_rva64_rax(0x35B8)
            a.label("rtl_cb_done")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_vfs_write_and_flush_with_short_or_noncanonical_outdir(self) -> None:
        import ctypes
        import subprocess

        imports = [
            "ZwCreateFile",
            "ZwWriteFile",
            "ZwFlushBuffersFile",
            "ZwClose",
        ]
        payload = b"KevlarShortPathOk"
        data_init = bytearray(0x400)
        len_path, _ = _put_wstr(data_init, 0x100, "\\??\\C:\\short_path_test.bin")
        data_init[0x200 : 0x200 + len(payload)] = payload

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.sub_rsp(0x68)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3100, len_path)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0xC0100000)
            a.lea_reg_rva(R8, 0x3040)
            a.lea_reg_rva(R9, 0x3010)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 5)  # FILE_OVERWRITE_IF
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3200)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, len(payload))
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwWriteFile"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["ZwFlushBuffersFile"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x68)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tdp = Path(tmp)
            drv_path = tdp / "short_test.sys"
            drv_path.write_bytes(sys_bytes)
            long_out = tdp / "runneradmin_long_outdir"
            (long_out / "sub").mkdir(parents=True, exist_ok=True)
            variants: list[str] = [str(long_out / "sub").replace("\\", "/") + "/.."]
            buf = ctypes.create_unicode_buffer(1024)
            n = ctypes.windll.kernel32.GetShortPathNameW(str(long_out), buf, 1024)
            if n > 0 and buf.value:
                variants.append(buf.value)
            for idx, out_arg in enumerate(variants):
                summary_path = tdp / f"summary_{idx}.json"
                cp = subprocess.run(
                    [
                        str(self.kevlar_exe),
                        str(drv_path),
                        "--offline",
                        "--out-dir",
                        out_arg,
                        "--summary-json",
                        str(summary_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(cp.returncode, 0, cp.stdout[-2000:] + cp.stderr[-1000:])
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, f"out_arg={out_arg}\n{summary}")
                vfs_file = long_out / "short_test" / "vfs" / "C" / "short_path_test.bin"
                self.assertTrue(vfs_file.exists(), f"missing {vfs_file} for out_arg={out_arg}")
                self.assertEqual(vfs_file.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
