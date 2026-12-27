#!/usr/bin/env python3
"""Regression tests for WDM Device Interfaces and PnP Notification registration, arrival/removal callbacks, symlink opening, and snapshot persistence."""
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


def _pack_guid(d1: int, d2: int, d3: int, d4: bytes) -> bytes:
    assert len(d4) == 8
    return struct.pack("<IHH8s", d1, d2, d3, d4)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPnpAndDeviceInterfaces(KevlarTestBase):
    def test_pnp_notifications_device_interfaces_and_snapshot(self) -> None:
        """Verify IoRegisterDeviceInterface, IoSetDeviceInterfaceState, IoGetDeviceInterfaces MULTI_SZ contract, IoGetDeviceInterfaceAlias, IoOpenDeviceInterfaceRegistryKey, IoRegisterPlugPlayNotification (live + existing), IoUnregisterPlugPlayNotification[Ex], ZwCreateFile via interface symlink, and snapshot persistence."""
        imports = [
            "RtlInitUnicodeString",
            "RtlEqualUnicodeString",
            "RtlFreeUnicodeString",
            "ExFreePool",
            "IoCreateDevice",
            "IoDeleteDevice",
            "IoRegisterDeviceInterface",
            "IoSetDeviceInterfaceState",
            "IoGetDeviceInterfaces",
            "IoGetDeviceInterfaceAlias",
            "IoOpenDeviceInterfaceRegistryKey",
            "IoRegisterPlugPlayNotification",
            "IoUnregisterPlugPlayNotification",
            "IoUnregisterPlugPlayNotificationEx",
            "ZwSetValueKey",
            "ZwCreateFile",
            "ZwDeviceIoControlFile",
            "ZwClose",
            "IofCompleteRequest",
        ]

        data_init = bytearray(0x1000)
        _put_wstr(data_init, 0x000, "\\Device\\KevlarPnpIfcDev")
        _put_wstr(data_init, 0x050, "bad\\ref")
        _put_wstr(data_init, 0x070, "port0")
        _put_wstr(data_init, 0x090, "PortSpeed")
        data_init[0x0C0:0x0D0] = _pack_guid(0x884B96C3, 0x56EF, 0x11D1, bytes.fromhex("BC8C00A0C91405DD"))
        data_init[0x0D0:0x0E0] = _pack_guid(0x4D1E55B2, 0xF16F, 0x11CF, bytes.fromhex("88CB001111000030"))
        struct.pack_into("<I", data_init, 0x0E0, 0x12345678)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x80)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            for us_rva, str_rva in ((0x3100, 0x3000), (0x3110, 0x3050), (0x3120, 0x3070), (0x3130, 0x3090)):
                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])

            a.lea_reg_label(RAX, "mj_ok")
            a.emit(b"\x49\x89\x44\x24\x70")  # MajorFunction[0] CREATE
            a.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")  # MajorFunction[2] CLOSE
            a.emit(b"\x49\x89\x84\x24\x00\x01\x00\x00")  # MajorFunction[18] CLEANUP
            a.lea_reg_label(RAX, "mj_ioctl")
            a.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")  # MajorFunction[14] DEVICE_CONTROL
            a.lea_reg_label(RAX, "drv_unload")
            a.emit(b"\x49\x89\x44\x24\x68")  # DriverObject->DriverUnload (+0x68)

            # IoCreateDevice(DrvObj, 0, &DevName, FILE_DEVICE_UNKNOWN=0x22, 0, FALSE, &DevObj[0x3500])
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3100)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3500)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3500)
            a.mov_reg_reg(R13, RAX)  # R13 = DevObj

            # 1) Invalid ReferenceString with backslash -> STATUS_INVALID_DEVICE_REQUEST (0xC0000010)
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x30C0)
            a.lea_reg_rva(R8, 0x3110)
            a.lea_reg_rva(R9, 0x3140)
            a.call_iat(iat["IoRegisterDeviceInterface"])
            a.cmp_eax_imm32(0xC0000010)
            a.jz("bad_ref_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("bad_ref_ok")

            # 2) Register primary interface GuidA + Ref="port0" -> LinkA at 0x3140
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x30C0)
            a.lea_reg_rva(R8, 0x3120)
            a.lea_reg_rva(R9, 0x3140)
            a.call_iat(iat["IoRegisterDeviceInterface"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Idempotent re-registration -> LinkADup at 0x3150 must equal LinkA
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x30C0)
            a.lea_reg_rva(R8, 0x3120)
            a.lea_reg_rva(R9, 0x3150)
            a.call_iat(iat["IoRegisterDeviceInterface"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_rva(RCX, 0x3140)
            a.lea_reg_rva(RDX, 0x3150)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlEqualUnicodeString"])
            a.test_al_al()
            a.jnz("dup_eq_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("dup_eq_ok")
            a.lea_reg_rva(RCX, 0x3150)
            a.call_iat(iat["RtlFreeUnicodeString"])

            # 3) Register alias interface GuidB + Ref="port0" -> LinkB at 0x3160 & verify IoGetDeviceInterfaceAlias
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x30D0)
            a.lea_reg_rva(R8, 0x3120)
            a.lea_reg_rva(R9, 0x3160)
            a.call_iat(iat["IoRegisterDeviceInterface"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.lea_reg_rva(RCX, 0x3140)
            a.lea_reg_rva(RDX, 0x30D0)
            a.lea_reg_rva(R8, 0x3170)  # AliasOut
            a.call_iat(iat["IoGetDeviceInterfaceAlias"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.lea_reg_rva(RCX, 0x3160)
            a.lea_reg_rva(RDX, 0x3170)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlEqualUnicodeString"])
            a.test_al_al()
            a.jnz("alias_eq_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("alias_eq_ok")
            a.lea_reg_rva(RCX, 0x3170)
            a.call_iat(iat["RtlFreeUnicodeString"])

            # 4) IoOpenDeviceInterfaceRegistryKey(&LinkA, KEY_ALL_ACCESS=0xF003F, &KeyH[0x3508]) + ZwSetValueKey + ZwClose
            a.lea_reg_rva(RCX, 0x3140)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3508)
            a.call_iat(iat["IoOpenDeviceInterfaceRegistryKey"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3130)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)  # REG_DWORD
            a.lea_reg_rva(RAX, 0x30E0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 5) IoGetDeviceInterfaces(&GuidA, NULL, 0, &List[0x3510]) while disabled -> STATUS_SUCCESS & single L'\0'
            a.lea_reg_rva(RCX, 0x30C0)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3510)
            a.call_iat(iat["IoGetDeviceInterfaces"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(0x3510)
            a.fail_if_zero(9, "epilog")
            a.emit(b"\x0F\xB7\x10")  # movzx edx, word ptr [rax]
            a.emit(b"\x85\xD2")
            a.jz("empty_multisz_ok")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("empty_multisz_ok")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ExFreePool"])

            # IoGetDeviceInterfaces(&GuidA, DevObj, DEVICE_INTERFACE_INCLUDE_NONACTIVE=1, &List[0x3510]) -> L'\\'
            a.lea_reg_rva(RCX, 0x30C0)
            a.mov_reg_reg(RDX, R13)
            a.mov_reg_imm64(R8, 1)
            a.lea_reg_rva(R9, 0x3510)
            a.call_iat(iat["IoGetDeviceInterfaces"])
            a.fail_if_nonzero_eax(10, "epilog")
            a.mov_rax_rva64(0x3510)
            a.fail_if_zero(11, "epilog")
            a.emit(b"\x66\x83\x38\x5C")
            a.jz("nonactive_multisz_ok")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("nonactive_multisz_ok")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ExFreePool"])

            # 6) Negative IoRegisterPlugPlayNotification(cat=2, flags=0, data=NULL, ...) -> 0xC000000D
            a.mov_reg_imm64(RCX, 2)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "pnp_cb1")
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x1111)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3518)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("neg_pnp_ok")
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label("neg_pnp_ok")

            # Valid IoRegisterPlugPlayNotification(cat=2, flags=0, &GuidA, DrvObj, pnp_cb1, 0x1111, &Entry1[0x3518])
            a.mov_reg_imm64(RCX, 2)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x30C0)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "pnp_cb1")
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x1111)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3518)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x3518)
            a.fail_if_zero(13, "epilog")
            a.mov_reg_imm64(RDX, 0xDEAD)
            a.cmp_rax_reg(RDX)
            a.jnz("not_dead_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("not_dead_ok")

            # 7) Enable LinkA -> STATUS_SUCCESS & fires pnp_cb1 arrival (0x3600 == 1)
            a.lea_reg_rva(RCX, 0x3140)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.fail_if_nonzero_eax(14, "epilog")

            # Enabling already-enabled LinkA -> STATUS_OBJECT_NAME_EXISTS (0x40000000) & no duplicate arrival
            a.lea_reg_rva(RCX, 0x3140)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.cmp_eax_imm32(0x40000000)
            a.jz("already_en_ok")
            a.mov_reg_imm64(RAX, 0xC0000E08)
            a.jmp_label("epilog")
            a.label("already_en_ok")
            a.mov_rax_rva64(0x3600)
            a.cmp_eax_imm32(1)
            a.jz("arr1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("arr1_ok")

            # Active IoGetDeviceInterfaces(&GuidA, NULL, 0, &List[0x3510]) now returns L'\\...'
            a.lea_reg_rva(RCX, 0x30C0)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3510)
            a.call_iat(iat["IoGetDeviceInterfaces"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x3510)
            a.emit(b"\x66\x83\x38\x5C")
            a.jz("active_multisz_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("active_multisz_ok")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ExFreePool"])

            # 8) Open enabled LinkA via ZwCreateFile + dispatch IOCTL 0x222004 + ZwClose
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3200)
            a.lea_reg_rva(RAX, 0x3140)
            a.mov_rva64_rax(0x3210)
            a.mov_reg_imm64(RAX, 0x240)
            a.mov_rva64_rax(0x3218)

            a.lea_reg_rva(RCX, 0x3520)
            a.mov_reg_imm64(RDX, 0xC0100080)
            a.lea_reg_rva(R8, 0x3200)
            a.lea_reg_rva(R9, 0x3240)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(16, "epilog")

            a.mov_rax_rva64(0x3520)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x222004)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3620)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 8)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwDeviceIoControlFile"])
            a.fail_if_nonzero_eax(17, "epilog")
            a.mov_rax_rva64(0x3620)
            a.mov_reg_imm64(RDX, 0x504E504F4B313021)
            a.cmp_rax_reg(RDX)
            a.jz("ioctl_magic_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0B)
            a.jmp_label("epilog")
            a.label("ioctl_magic_ok")

            a.mov_rax_rva64(0x3520)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 9) Register second PnP callback with PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES (1)
            a.mov_reg_imm64(RCX, 2)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x30C0)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "pnp_cb2")
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x2222)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3528)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.mov_rax_rva64(0x3610)
            a.cmp_eax_imm32(1)
            a.jz("existing_cb_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0C)
            a.jmp_label("epilog")
            a.label("existing_cb_ok")

            a.mov_rax_rva64(0x3528)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(19, "epilog")

            # Double unregister -> STATUS_INVALID_PARAMETER (0xC000000D)
            a.mov_rax_rva64(0x3528)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotification"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("double_unreg_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0D)
            a.jmp_label("epilog")
            a.label("double_unreg_ok")

            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x80)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # --- mj_ok(DevObj, Irp) ---
            a.label("mj_ok")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x41\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # --- mj_ioctl(DevObj, Irp) ---
            a.label("mj_ioctl")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\x48\x8B\x41\x18")
            a.mov_reg_imm64(RDX, 0x504E504F4B313021)
            a.emit(b"\x48\x89\x10")
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x41\x38\x08\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # --- pnp_cb1(NotificationStruct, Context) ---
            a.label("pnp_cb1")
            a.mov_reg_imm64(RAX, 0x1111)
            a.emit(b"\x48\x39\xC2")  # cmp rdx, rax
            a.jnz("cb1_bad")
            # Version == 1 (+0x00) and Size == 0x30 (+0x02) -> combined dword 0x00300001
            a.emit(b"\x8B\x01")
            a.cmp_eax_imm32(0x00300001)
            a.jnz("cb1_bad")
            # SymbolicLinkName (+0x28) -> Buffer[0] == L'\\'
            a.emit(b"\x4C\x8B\x49\x28")  # mov r9, [rcx+0x28]
            a.emit(b"\x4D\x85\xC9")      # test r9, r9
            a.jz("cb1_bad")
            a.emit(b"\x4D\x8B\x51\x08")  # mov r10, [r9+0x08] (Buffer)
            a.emit(b"\x66\x41\x83\x3A\x5C")  # cmp word ptr [r10], L'\\'
            a.jnz("cb1_bad")
            # Event.Data1 at [rcx+0x04]: 0xCB3A4004 = Arrival, 0xCB3A4005 = Removal
            a.emit(b"\x8B\x41\x04")
            a.cmp_eax_imm32(0xCB3A4004)
            a.jz("cb1_is_arr")
            a.cmp_eax_imm32(0xCB3A4005)
            a.jz("cb1_is_rem")
            a.jmp_label("cb1_bad")
            a.label("cb1_is_arr")
            a.mov_rax_rva64(0x3600)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3600)
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("cb1_is_rem")
            a.mov_rax_rva64(0x3608)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3608)
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("cb1_bad")
            a.mov_rax_rva64(0x3618)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3618)
            a.xor_reg_reg(RAX)
            a.ret()

            # --- pnp_cb2(NotificationStruct, Context) ---
            a.label("pnp_cb2")
            a.mov_reg_imm64(RAX, 0x2222)
            a.emit(b"\x48\x39\xC2")
            a.jnz("cb2_out")
            a.emit(b"\x8B\x41\x04")
            a.cmp_eax_imm32(0xCB3A4004)
            a.jnz("cb2_out")
            a.mov_rax_rva64(0x3610)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3610)
            a.label("cb2_out")
            a.xor_reg_reg(RAX)
            a.ret()

            # --- drv_unload(DriverObject) ---
            a.label("drv_unload")
            a.push_reg(RBX)
            a.sub_rsp(0x60)

            a.lea_reg_rva(RCX, 0x3140)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.mov_rva64_rax(0x3630)

            a.lea_reg_rva(RCX, 0x3140)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.mov_rva64_rax(0x3638)

            # ZwCreateFile on disabled LinkA -> must return 0xC0000034 (STATUS_OBJECT_NAME_NOT_FOUND)
            a.lea_reg_rva(RCX, 0x3520)
            a.mov_reg_imm64(RDX, 0xC0100080)
            a.lea_reg_rva(R8, 0x3200)
            a.lea_reg_rva(R9, 0x3240)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.mov_rva64_rax(0x3640)

            a.mov_rax_rva64(0x3518)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotificationEx"])
            a.mov_rva64_rax(0x3648)

            a.mov_rax_rva64(0x3518)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotificationEx"])
            a.mov_rva64_rax(0x3650)

            a.lea_reg_rva(RCX, 0x3140)
            a.call_iat(iat["RtlFreeUnicodeString"])
            a.lea_reg_rva(RCX, 0x3160)
            a.call_iat(iat["RtlFreeUnicodeString"])
            a.mov_rax_rva64(0x3500)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])

            a.mov_reg_imm64(RAX, 0x554E4C445F504E50)  # 'UNLD_PNP'
            a.mov_rva64_rax(0x3658)

            a.add_rsp(0x60)
            a.pop_reg(RBX)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, bytes(data_init))
        with tempfile.TemporaryDirectory(prefix="kevlar_r10_pnp_") as td:
            work = Path(td)
            snap_dir = work / "snap"
            _, summary1 = self.run_kevlar(work, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertTrue(summary1["driver_entry_completed"])
            self.assertEqual(summary1["driver_entry_status"], "0x0", f"DriverEntry failed: {summary1}")
            self.assertEqual(summary1["seh_count"], 0)
            self.assertEqual(summary1["unimplemented_stubs"], [])
            cb_tsv = (snap_dir / "callbacks.tsv").read_text(encoding="utf-8")
            self.assertIn("dev_ifc\t", cb_tsv)
            self.assertIn("pnp_notify\t", cb_tsv)

            dump_file = work / "pnp_state.bin"
            replay_json = work / "replay.json"
            replay_json.write_text(
                json.dumps(
                    {
                        "ops": [
                            {"op": "unload"},
                            {"op": "dump_mem", "addr": "0xFFFFF80100003600", "size": 0x60, "out_file": str(dump_file)},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            work2 = work / "restore_run"
            work2.mkdir()
            _, summary2 = self.run_kevlar(
                work2,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--replay-ioctl", str(replay_json)],
            )
            self.assertTrue(summary2["driver_unload_executed"])
            self.assertEqual(summary2["seh_count"], 0)
            self.assertTrue(dump_file.is_file())
            st = dump_file.read_bytes()
            cb1_arr, cb1_rem, cb2_arr, cb1_bad = struct.unpack_from("<QQQQ", st, 0x00)
            dis1, dis2, open_dis, unreg1, unreg2, marker = struct.unpack_from("<QQQQQQ", st, 0x30)
            self.assertEqual(cb1_arr, 1)
            self.assertEqual(cb1_rem, 1)
            self.assertEqual(cb2_arr, 1)
            self.assertEqual(cb1_bad, 0)
            self.assertEqual(dis1 & 0xFFFFFFFF, 0)
            self.assertEqual(dis2 & 0xFFFFFFFF, 0)
            self.assertEqual(open_dis & 0xFFFFFFFF, 0xC0000034)
            self.assertEqual(unreg1 & 0xFFFFFFFF, 0)
            self.assertEqual(unreg2 & 0xFFFFFFFF, 0xC000000D)
            self.assertEqual(marker, 0x554E4C445F504E50)

    def test_pnp_self_unregister_target_device_remove_and_long_vreg_path(self) -> None:
        """Verify >260-char VReg IoOpenDeviceInterfaceRegistryKey read/delete, DriverObject/FileObject PnP validation, ObReferenceObjectByHandle 0xC0000024 type-mismatch ordering, self-unregistering PnP callback, and EventCategoryTargetDeviceChange GUID_TARGET_DEVICE_REMOVE_COMPLETE."""
        imports = [
            "RtlInitUnicodeString",
            "RtlFreeUnicodeString",
            "IoCreateDevice",
            "IoDeleteDevice",
            "IoRegisterDeviceInterface",
            "IoSetDeviceInterfaceState",
            "IoOpenDeviceInterfaceRegistryKey",
            "IoRegisterPlugPlayNotification",
            "IoUnregisterPlugPlayNotification",
            "ZwSetValueKey",
            "ZwQueryValueKey",
            "ZwDeleteValueKey",
            "ZwCreateFile",
            "ZwClose",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "PsThreadType",
            "IoFileObjectType",
            "IofCompleteRequest",
        ]

        data_init = bytearray(0x1000)
        _put_wstr(data_init, 0x000, "\\Device\\KevlarPnpTargetDev")
        _put_wstr(data_init, 0x050, "port_extended_long_reference_token_0123456789")
        _put_wstr(data_init, 0x0D0, "PortSpeedLongPathValue")
        data_init[0x120:0x130] = _pack_guid(0x884B96C3, 0x56EF, 0x11D1, bytes.fromhex("BC8C00A0C91405DD"))
        struct.pack_into("<I", data_init, 0x130, 0xCAFE1234)

        def build_code_clean(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x80)
            a.mov_reg_reg(R12, RCX)  # DriverObject
            for us_rva, str_rva in ((0x3200, 0x3000), (0x3210, 0x3050), (0x3220, 0x30D0)):
                a.lea_reg_rva(RCX, us_rva)
                a.lea_reg_rva(RDX, str_rva)
                a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_label(RAX, "mj_ok2")
            a.emit(b"\x49\x89\x44\x24\x70")
            a.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")
            a.emit(b"\x49\x89\x84\x24\x00\x01\x00\x00")
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3200)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3500)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3500)
            a.mov_reg_reg(R13, RAX)
            # 1) IoRegisterDeviceInterface + >260-char VReg set/query/delete
            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3120)
            a.lea_reg_rva(R8, 0x3210)
            a.lea_reg_rva(R9, 0x3240)
            a.call_iat(iat["IoRegisterDeviceInterface"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RCX, 0x3240)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3508)
            a.call_iat(iat["IoOpenDeviceInterfaceRegistryKey"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3220)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, 0x3130)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3220)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3700)
            a.mov_reg_imm64(RAX, 32)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3740)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.emit(b"\x8B\x05" + struct.pack("<i", 0x370C - (a.rva + 6)))
            a.cmp_eax_imm32(0xCAFE1234)
            a.jz("vreg_long_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("epilog")
            a.label("vreg_long_read_ok")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3220)
            a.call_iat(iat["ZwDeleteValueKey"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3220)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3700)
            a.mov_reg_imm64(RAX, 32)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3740)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            a.cmp_eax_imm32(0xC0000034)
            a.jz("vreg_long_del_ok")
            a.mov_reg_imm64(RAX, 0xC0000E22)
            a.jmp_label("epilog")
            a.label("vreg_long_del_ok")
            a.mov_rax_rva64(0x3508)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 3) Negative IoRegisterPlugPlayNotification checks: DriverObject == NULL -> 0xC000000D
            a.mov_reg_imm64(RCX, 2)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3120)
            a.xor_reg_reg(R9)  # NULL DriverObject
            a.lea_reg_label(RAX, "self_unreg_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3518)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("null_drv_ok")
            a.mov_reg_imm64(RAX, 0xC0000E23)
            a.jmp_label("epilog")
            a.label("null_drv_ok")
            # EventCategoryTargetDeviceChange (3) with non-FILE_OBJECT (&GuidA) -> 0xC0000024
            a.mov_reg_imm64(RCX, 3)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3120)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "target_rem_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3518)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.cmp_eax_imm32(0xC0000024)
            a.jz("bad_fo_type_ok")
            a.mov_reg_imm64(RAX, 0xC0000E24)
            a.jmp_label("epilog")
            a.label("bad_fo_type_ok")
            # 4) Enable LinkA & open via ZwCreateFile -> FileH [0x3520]
            a.lea_reg_rva(RCX, 0x3240)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3300)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rva64_rax(0x3310)
            a.mov_reg_imm64(RAX, 0x240)
            a.mov_rva64_rax(0x3318)
            a.lea_reg_rva(RCX, 0x3520)
            a.mov_reg_imm64(RDX, 0xC0100080)
            a.lea_reg_rva(R8, 0x3300)
            a.lea_reg_rva(R9, 0x3340)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x40, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_rsp_off_reg(0x50, RAX)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(8, "epilog")
            # 5) ObReferenceObjectByHandle type-mismatch checks (0xC0000024, NOT 0xC0000008!)
            for h_from_mem in (True, False):
                a.mov_rax_rva64(iat["PsThreadType"])
                a.emit(b"\x4C\x8B\x00")
                if h_from_mem:
                    a.mov_rax_rva64(0x3520)
                    a.mov_reg_reg(RCX, RAX)
                else:
                    a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(RAX, 0x3528)
                a.mov_rsp_off_reg(0x20, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ObReferenceObjectByHandle"])
                a.cmp_eax_imm32(0xC0000024)
                lbl_ok = "file_vs_thr_ok" if h_from_mem else "curproc_vs_thr_ok"
                a.jz(lbl_ok)
                a.mov_reg_imm64(RAX, 0xC0000E25 if h_from_mem else 0xC0000E26)
                a.jmp_label("epilog")
                a.label(lbl_ok)
            # ObReferenceObjectByHandle(FileH, 0, *IoFileObjectType, 0, &FileObj[0x3530], NULL) -> 0x0
            a.mov_rax_rva64(iat["IoFileObjectType"])
            a.emit(b"\x4C\x8B\x00")
            a.mov_rax_rva64(0x3520)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3530)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3530)
            a.mov_reg_reg(R14, RAX)
            # 6) Self-unregistering callback inside active PnP notification
            a.mov_reg_imm64(RCX, 2)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3120)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "self_unreg_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3540)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(10, "epilog")
            a.lea_reg_rva(RCX, 0x3240)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.lea_reg_rva(RCX, 0x3240)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["IoSetDeviceInterfaceState"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x3600)
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(0x3608)
            a.cmp_eax_imm32(1)
            a.jz("self_unreg_once_ok")
            a.mov_reg_imm64(RAX, 0xC0000E27)
            a.jmp_label("epilog")
            a.label("self_unreg_once_ok")

            # Post-callback unregister on already self-unregistered EntrySelf -> 0xC000000D
            a.mov_rax_rva64(0x3540)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotification"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("self_unreg_reclaimed_ok")
            a.mov_reg_imm64(RAX, 0xC0000E28)
            a.jmp_label("epilog")
            a.label("self_unreg_reclaimed_ok")

            # 7) EventCategoryTargetDeviceChange (3) on FileObj -> fires GUID_TARGET_DEVICE_REMOVE_COMPLETE on IoDeleteDevice
            a.mov_reg_imm64(RCX, 3)
            a.xor_reg_reg(RDX)
            a.mov_reg_reg(R8, R14)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_label(RAX, "target_rem_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_reg(RAX, R14)  # Context = FileObj
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3548)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoRegisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(14, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoDeleteDevice"])

            a.mov_rax_rva64(0x3610)
            a.cmp_eax_imm32(1)
            a.jz("target_dev_rem_ok")
            a.mov_reg_imm64(RAX, 0xC0000E29)
            a.jmp_label("epilog")
            a.label("target_dev_rem_ok")

            a.mov_rax_rva64(0x3548)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoUnregisterPlugPlayNotification"])
            a.fail_if_nonzero_eax(15, "epilog")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3520)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.lea_reg_rva(RCX, 0x3240)
            a.call_iat(iat["RtlFreeUnicodeString"])

            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x80)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("mj_ok2")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RDX)
            a.emit(b"\xC7\x41\x30\x00\x00\x00\x00")
            a.emit(b"\x48\xC7\x41\x38\x00\x00\x00\x00")
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # self_unreg_cb(NotificationStruct, Context=&EntrySelf)
            a.label("self_unreg_cb")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x3608)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3608)
            a.emit(b"\x48\x8B\x0A")  # mov rcx, [rdx] (EntrySelf)
            a.call_iat(iat["IoUnregisterPlugPlayNotification"])
            a.mov_rva64_rax(0x3600)
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # target_rem_cb(NotificationStruct, Context=FileObj)
            a.label("target_rem_cb")
            a.emit(b"\x8B\x01")  # Version=1, Size=0x20 -> 0x00200001
            a.cmp_eax_imm32(0x00200001)
            a.jnz("tr_out")
            a.emit(b"\x8B\x41\x04")  # GUID_TARGET_DEVICE_REMOVE_COMPLETE.Data1 = 0xCB3A4008
            a.cmp_eax_imm32(0xCB3A4008)
            a.jnz("tr_out")
            a.emit(b"\x48\x3B\x51\x18")  # cmp rdx, [rcx+0x18] (FileObject)
            a.jnz("tr_out")
            a.mov_rax_rva64(0x3610)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3610)
            a.label("tr_out")
            a.xor_reg_reg(RAX)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code_clean, bytes(data_init))
        with tempfile.TemporaryDirectory(prefix="kevlar_r10_pnp_long_") as td:
            deep_work = Path(td) / ("d" * 75) / ("s" * 75)
            deep_work.mkdir(parents=True)
            _, summary = self.run_kevlar(deep_work, sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(summary["driver_entry_status"], "0x0", f"DriverEntry failed: {summary}")
            self.assertEqual(summary["seh_count"], 0)
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
