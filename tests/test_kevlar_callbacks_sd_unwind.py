#!/usr/bin/env python3
"""Unit tests for minifilter/Cm/Ob callbacks, SeCaptureSecurityDescriptor, and RtlVirtualUnwind."""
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
class TestKevlarCallbacksSdUnwind(KevlarTestBase):
    def test_minifilter_wait_file_unload_and_cm_ob_callbacks(self) -> None:
        imports = [
            "FltRegisterFilter",
            "FltStartFiltering",
            "FltUnregisterFilter",
            "FltAllocateCallbackData",
            "FltFreeCallbackData",
            "FltCreateFile",
            "FltClose",
            "FltCancellableWaitForSingleObject",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeDelayExecutionThread",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ZwWaitForSingleObject",
            "ZwWriteFile",
            "ZwCreateKey",
            "ZwSetValueKey",
            "ZwClose",
            "CmRegisterCallbackEx",
            "CmUnRegisterCallback",
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "PsProcessType",
        ]

        data_init = bytearray(0x700)
        len_missing, _ = _put_wstr(data_init, 0x200, "\\??\\C:\\r5_missing_dir\\nope.bin")
        len_flt_ok, _ = _put_wstr(data_init, 0x280, "\\??\\C:\\r5_flt_created.bin")
        len_alt1, _ = _put_wstr(data_init, 0x300, "320500")
        len_alt2, _ = _put_wstr(data_init, 0x320, "320501")
        len_reg_cm, _ = _put_wstr(data_init, 0x340, "\\Registry\\Machine\\SOFTWARE\\KevlarR5Cm")
        len_val_cm, _ = _put_wstr(data_init, 0x3C0, "GuardedVal")
        len_missing_file, _ = _put_wstr(data_init, 0x600, "\\??\\C:\\r5_missing_nope.bin")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x80)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 1) FltRegisterFilter with FilterUnloadCallback at FLT_REGISTRATION+0x18 (Size=0x68, Version=0x0202)
            a.mov_reg_imm64(RAX, 0x02020068)
            a.mov_rva64_rax(0x3080)
            a.lea_reg_label(RAX, "flt_unload_cb")
            a.mov_rva64_rax(0x3098)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3080)
            a.lea_reg_rva(R8, 0x3000)  # &gFilter
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(2, "epilog")

            # FltAllocateCallbackData + FltFreeCallbackData
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3008)
            a.call_iat(iat["FltAllocateCallbackData"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltFreeCallbackData"])

            # 2a) FltCreateFile FILE_OPEN(1) with missing parent dir -> MUST fail 0xC000003A & not create parent dir!
            _emit_init_oa(a, 0x3040, 0x3030, 0x3200, len_missing)
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3010)  # &hFile
            a.mov_reg_imm64(R9, 0x80100000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)  # &iosb
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)  # AllocSize
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x38, RAX)  # FileAttrs
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x40, RAX)  # ShareAccess
            a.mov_reg_imm64(RAX, 1)       # FILE_OPEN
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x50, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x58, RAX)
            a.mov_rsp_off_reg(0x60, RAX)
            a.mov_rsp_off_reg(0x68, RAX)
            a.call_iat(iat["FltCreateFile"])
            a.cmp_eax_imm32(0xC000003A)
            a.jz("flt_open_missing_dir_ok")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("flt_open_missing_dir_ok")

            # 2b) FltCreateFile FILE_OPEN(1) on missing file in existing root -> MUST fail 0xC0000034!
            _emit_init_oa(a, 0x3040, 0x3030, 0x3600, len_missing_file)
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3010)
            a.mov_reg_imm64(R9, 0x80100000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 1)       # FILE_OPEN
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x50, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x58, RAX)
            a.mov_rsp_off_reg(0x60, RAX)
            a.mov_rsp_off_reg(0x68, RAX)
            a.call_iat(iat["FltCreateFile"])
            a.cmp_eax_imm32(0xC0000034)
            a.jz("flt_open_missing_ok")
            a.mov_reg_imm64(RAX, 0xC0000F44)
            a.jmp_label("epilog")
            a.label("flt_open_missing_ok")

            # FltCreateFile FILE_CREATE(2) + FltClose -> must genuinely close handle!
            _emit_init_oa(a, 0x3040, 0x3030, 0x3280, len_flt_ok)
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3010)
            a.mov_reg_imm64(R9, 0xC0100000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_reg_imm64(RAX, 2)  # FILE_CREATE
            a.mov_rsp_off_reg(0x48, RAX)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x50, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x58, RAX)
            a.mov_rsp_off_reg(0x60, RAX)
            a.mov_rsp_off_reg(0x68, RAX)
            a.call_iat(iat["FltCreateFile"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltClose"])
            a.fail_if_nonzero_eax(6, "epilog")

            # Writing to closed handle must fail (proving FltClose was NOT a no-op!)
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["ZwWriteFile"])
            a.emit(b"\x85\xC0")
            a.jnz("flt_closed_verified")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("flt_closed_verified")

            # 3) FltCancellableWaitForSingleObject must truly block until worker thread sets KEVENT!
            a.lea_reg_rva(RCX, 0x3100)  # _KEVENT (24 B)
            a.xor_reg_reg(RDX)          # NotificationEvent
            a.xor_reg_reg(R8)           # FALSE
            a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, 0x3120)  # &hThread
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_label(RAX, "flt_wait_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["FltCancellableWaitForSingleObject"])
            a.fail_if_nonzero_eax(9, "epilog")
            # Worker MUST have written 0xBEEF7777 to [.data+0x3128] before signaling event!
            a.mov_rax_rva64(0x3128)
            a.cmp_eax_imm32(0xBEEF7777)
            a.jz("flt_wait_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("flt_wait_ok")

            a.mov_rax_rva64(0x3120)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.mov_rax_rva64(0x3120)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # 4) CmRegisterCallbackEx: unique cookies, live SetValueKey veto, and double-unregister rejection!
            a.mov_reg_imm64(RAX, (len_alt1 & 0xFFFF) | (((len_alt1 + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3130)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3138)
            a.lea_reg_label(RCX, "cm_guard_cb")
            a.lea_reg_rva(RDX, 0x3130)
            a.mov_reg_reg(R8, R12)
            a.mov_reg_imm64(R9, 0x1234)
            a.lea_reg_rva(RAX, 0x3150)  # &Cookie1
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_reg_imm64(RAX, (len_alt2 & 0xFFFF) | (((len_alt2 + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3140)
            a.lea_reg_rva(RAX, 0x3320)
            a.mov_rva64_rax(0x3148)
            a.lea_reg_label(RCX, "cm_guard_cb")
            a.lea_reg_rva(RDX, 0x3140)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3158)  # &Cookie2
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(12, "epilog")

            # Cookie1 != Cookie2
            a.mov_rax_rva64(0x3150)
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3158 - (a.rva + 7)))
            a.cmp_rax_reg(RCX)
            a.jnz("cm_cookies_distinct")
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("cm_cookies_distinct")

            # Unregister Cookie2 -> 0; second unregister Cookie2 -> 0xC000000D!
            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.fail_if_nonzero_eax(14, "epilog")
            a.mov_rax_rva64(0x3158)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.cmp_eax_imm32(0xC000000D)
            a.jz("cm_double_unreg_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("cm_double_unreg_ok")

            # Test live Cm callback blocking Type==0xDEAD with STATUS_ACCESS_DENIED (0xC0000022)
            _emit_init_oa(a, 0x3040, 0x3030, 0x3340, len_reg_cm)
            a.lea_reg_rva(RCX, 0x3160)
            a.mov_reg_imm64(RDX, 0x2001F)
            a.lea_reg_rva(R8, 0x3040)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(16, "epilog")

            a.mov_reg_imm64(RAX, (len_val_cm & 0xFFFF) | (((len_val_cm + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3030)
            a.lea_reg_rva(RAX, 0x33C0)
            a.mov_rva64_rax(0x3038)
            a.mov_rax_rva64(0x3160)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3030)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0xDEAD)  # vetoed type!
            a.lea_reg_rva(RAX, 0x3168)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("cm_veto_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("cm_veto_ok")

            a.mov_rax_rva64(0x3160)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.mov_rax_rva64(0x3150)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.fail_if_nonzero_eax(18, "epilog")

            # 5) ObRegisterCallbacks: 2 distinct handles + altitude collision check + ObUnRegisterCallbacks
            # OB_OPERATION_REGISTRATION (0x20 B) at .data+0x3500; OB_CALLBACK_REGISTRATION (0x28 B) at .data+0x3540
            a.emit(b"\x48\x8D\x05" + struct.pack("<i", iat["PsProcessType"] - (a.rva + 7)))
            a.mov_rva64_rax(0x3500)
            a.mov_reg_imm64(RAX, 1)  # OB_OPERATION_HANDLE_CREATE
            a.mov_rva64_rax(0x3508)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x3510)

            a.mov_reg_imm64(RAX, 0x00010100)  # Version=0x100, OperationRegistrationCount=1
            a.mov_rva64_rax(0x3540)
            a.mov_rax_rva64(0x3130)
            a.mov_rva64_rax(0x3548)
            a.mov_rax_rva64(0x3138)
            a.mov_rva64_rax(0x3550)
            a.lea_reg_rva(RAX, 0x3500)
            a.mov_rva64_rax(0x3560)

            a.lea_reg_rva(RCX, 0x3540)
            a.lea_reg_rva(RDX, 0x3580)  # &ObHandle1
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(19, "epilog")

            # Duplicate altitude must return 0xC01C0015!
            a.lea_reg_rva(RCX, 0x3540)
            a.lea_reg_rva(RDX, 0x3588)
            a.call_iat(iat["ObRegisterCallbacks"])
            a.cmp_eax_imm32(0xC01C0015)
            a.jz("ob_alt_collision_ok")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label("ob_alt_collision_ok")

            # Second registration with altitude 2 -> distinct handle!
            a.mov_rax_rva64(0x3140)
            a.mov_rva64_rax(0x3548)
            a.mov_rax_rva64(0x3148)
            a.mov_rva64_rax(0x3550)
            a.lea_reg_rva(RCX, 0x3540)
            a.lea_reg_rva(RDX, 0x3588)  # &ObHandle2
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(21, "epilog")

            a.mov_rax_rva64(0x3580)
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3588 - (a.rva + 7)))
            a.cmp_rax_reg(RCX)
            a.jnz("ob_handles_distinct")
            a.mov_reg_imm64(RAX, 0xC0000F16)
            a.jmp_label("epilog")
            a.label("ob_handles_distinct")

            a.mov_rax_rva64(0x3580)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObUnRegisterCallbacks"])
            a.mov_rax_rva64(0x3588)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObUnRegisterCallbacks"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x80)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker for FltCancellableWaitForSingleObject
            a.label("flt_wait_worker")
            a.sub_rsp(0x28)
            a.mov_reg_imm64(RAX, (-100000) & 0xFFFFFFFFFFFFFFFF)  # -10 ms
            a.mov_rva64_rax(0x3170)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3170)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.mov_reg_imm64(RAX, 0xBEEF7777)
            a.mov_rva64_rax(0x3128)
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()

            # FilterUnloadCallback(Flags=RCX) -> calls FltUnregisterFilter(gFilter)
            a.label("flt_unload_cb")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltUnregisterFilter"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # Cm RegistryCallback(CallbackContext=RCX, Argument1=RDX, Argument2=R8)
            a.label("cm_guard_cb")
            a.mov_reg_reg(RAX, RDX)
            a.cmp_eax_imm32(1)  # RegNtSetValueKey
            a.jnz("cm_allow")
            a.emit(b"\x41\x8B\x40\x14")  # mov eax, [r8+0x14] (REG_SET_VALUE_KEY_INFORMATION.Type)
            a.cmp_eax_imm32(0xDEAD)
            a.jnz("cm_allow")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.ret()
            a.label("cm_allow")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("ob_pre_cb")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes, extra_args=["--test-unload"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertFalse((tmp_path / "out" / "vfs" / "C" / "r5_missing_dir").exists())
            self.assertTrue(summary["driver_unload_executed"], json.dumps(summary, indent=2))
            api_names = {entry["name"] for entry in summary.get("resolved_apis", [])}
            self.assertIn("FltUnregisterFilter", api_names, json.dumps(summary, indent=2))

    def test_security_descriptor_capture_and_rtl_virtual_unwind_context_pointers(self) -> None:
        imports = [
            "RtlCreateSecurityDescriptor",
            "RtlInitializeSid",
            "RtlSubAuthoritySid",
            "RtlCreateAcl",
            "RtlAddAccessAllowedAce",
            "RtlSetOwnerSecurityDescriptor",
            "RtlSetGroupSecurityDescriptor",
            "RtlSetDaclSecurityDescriptor",
            "RtlLengthSecurityDescriptor",
            "RtlValidRelativeSecurityDescriptor",
            "RtlGetOwnerSecurityDescriptor",
            "RtlGetDaclSecurityDescriptor",
            "RtlEqualSid",
            "SeCaptureSecurityDescriptor",
            "SeReleaseSecurityDescriptor",
            "RtlCaptureContext",
            "RtlLookupFunctionEntry",
            "RtlVirtualUnwind",
            "RtlZeroMemory",
        ]

        data_init = bytearray(0x200)
        # SID_IDENTIFIER_AUTHORITY NT_AUTHORITY = {0,0,0,0,0,5} at .data+0x00
        data_init[0:6] = b"\x00\x00\x00\x00\x00\x05"

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x50)
            a.label("entry_prolog_end")

            # 1) Build absolute 40-byte SECURITY_DESCRIPTOR at .data+0x3020
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["RtlCreateSecurityDescriptor"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Owner SID S-1-5-18 (12 B) at .data+0x3060; Group SID S-1-5-32-544 (16 B) at .data+0x3080
            a.lea_reg_rva(RCX, 0x3060)
            a.lea_reg_rva(RDX, 0x3000)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlInitializeSid"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RCX, 0x3060)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["RtlSubAuthoritySid"])
            a.emit(b"\xC7\x00" + struct.pack("<I", 18))

            a.lea_reg_rva(RCX, 0x3080)
            a.lea_reg_rva(RDX, 0x3000)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlInitializeSid"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["RtlSubAuthoritySid"])
            a.emit(b"\xC7\x00" + struct.pack("<I", 32))
            a.emit(b"\xC7\x40\x04" + struct.pack("<I", 544))

            # 64-byte DACL at .data+0x30A0
            a.lea_reg_rva(RCX, 0x30A0)
            a.mov_reg_imm64(RDX, 64)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlCreateAcl"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_rva(RCX, 0x30A0)
            a.mov_reg_imm64(RDX, 2)
            a.mov_reg_imm64(R8, 0x10000000)
            a.lea_reg_rva(R9, 0x3060)
            a.call_iat(iat["RtlAddAccessAllowedAce"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.lea_reg_rva(RCX, 0x3020)
            a.lea_reg_rva(RDX, 0x3060)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlSetOwnerSecurityDescriptor"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.lea_reg_rva(RCX, 0x3020)
            a.lea_reg_rva(RDX, 0x3080)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlSetGroupSecurityDescriptor"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x30A0)
            a.xor_reg_reg(R9)
            a.call_iat(iat["RtlSetDaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(8, "epilog")

            # Absolute SD length == 40 + 12 + 16 + 64 == 132
            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["RtlLengthSecurityDescriptor"])
            a.cmp_eax_imm32(132)
            a.jz("abs_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("abs_len_ok")

            # 2) SeCaptureSecurityDescriptor(&AbsSd) -> R12 = Cap1 (112-byte self-relative SD)
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(RDX, 1)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["SeCaptureSecurityDescriptor"])
            a.fail_if_nonzero_eax(10, "epilog")
            a.mov_rax_rva64(0x3100)
            a.fail_if_zero(11, "epilog")
            a.mov_reg_reg(R12, RAX)

            # 3) Re-capture Cap1 (>40-byte self-relative SD!) -> R13 = Cap2; verify length==112, Owner SID, and DACL!
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3108)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["SeCaptureSecurityDescriptor"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x3108)
            a.fail_if_zero(13, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["RtlLengthSecurityDescriptor"])
            a.cmp_eax_imm32(112)
            a.jz("cap2_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label("cap2_len_ok")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 112)
            a.mov_reg_imm64(R8, 3)  # OWNER | GROUP
            a.call_iat(iat["RtlValidRelativeSecurityDescriptor"])
            a.test_al_al()
            a.jnz("cap2_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0F)
            a.jmp_label("epilog")
            a.label("cap2_valid_ok")

            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3110)  # &OwnerOut
            a.lea_reg_rva(R8, 0x3118)   # &DefOut
            a.call_iat(iat["RtlGetOwnerSecurityDescriptor"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(0x3110)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3060)
            a.call_iat(iat["RtlEqualSid"])
            a.test_al_al()
            a.jnz("owner_eq_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("owner_eq_ok")

            a.mov_reg_reg(RCX, R13)
            a.lea_reg_rva(RDX, 0x3118)  # &DaclPres
            a.lea_reg_rva(R8, 0x3120)   # &DaclOut
            a.lea_reg_rva(R9, 0x3128)   # &DaclDef
            a.call_iat(iat["RtlGetDaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.mov_rax_rva64(0x3120)
            a.fail_if_zero(19, "epilog")
            a.emit(b"\x0F\xB7\x40\x04")  # movzx eax, word ptr [rax+4] (ACL.AceCount)
            a.cmp_eax_imm32(1)
            a.jz("dacl_ace_ok")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label("dacl_ace_ok")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["SeReleaseSecurityDescriptor"])
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["SeReleaseSecurityDescriptor"])

            # 4) Call unwind_probe_begin to verify RtlVirtualUnwind EstablisherFrame & KNONVOLATILE_CONTEXT_POINTERS!
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "unwind_probe_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.fail_if_nonzero_eax(21, "epilog")
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("entry_end")

            # Helper with tracked prolog:
            #   +0: push r12 (2 B: 41 54) -> offset 2
            #   +2: push rbx (1 B: 53)    -> offset 3
            #   +3: sub rsp, 0x48 (4 B: 48 83 EC 48) -> offset 7
            #   +7: movaps [rsp+0x30], xmm6 (5 B: 0F 29 74 24 30) -> offset 12
            # Note: entry RSP % 16 == 8; push r12 (8) + push rbx (8) + 0x48 (72) => total 88 => RSP % 16 == 0!
            # So [rsp+0x30] is 16-byte aligned!
            a.label("unwind_probe_begin")
            a.emit(b"\x41\x54")              # push r12
            a.emit(b"\x53")                  # push rbx
            a.emit(b"\x48\x83\xEC\x48")      # sub rsp, 0x48
            a.emit(b"\x0F\x29\x74\x24\x30")  # movaps [rsp+0x30], xmm6
            a.label("unwind_probe_prolog_end")

            a.emit(b"\x48\x89\xE3")  # mov rbx, rsp (ExpectedBodyRsp!)

            # Zero CONTEXT (.data+0x3200, 0x4D0 B) and KNONVOLATILE_CONTEXT_POINTERS (.data+0x3700, 0x100 B)
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 0x600)
            a.call_iat(iat["RtlZeroMemory"])

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["RtlCaptureContext"])

            # RtlLookupFunctionEntry(Ctx.Rip at [0x32F8], &ImgBase at [0x3140], NULL)
            a.mov_rax_rva64(0x32F8)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x3140)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.fail_if_zero(22, "unwind_probe_epilog")
            a.mov_reg_reg(R12, RAX)  # FunctionEntry

            # RtlVirtualUnwind(0, ImgBase, Ctx.Rip, Rf, &Ctx, &HandlerData, &EstFrame, &CtxPtrs)
            a.xor_reg_reg(RCX)
            a.mov_rax_rva64(0x3140)
            a.mov_reg_reg(RDX, RAX)
            a.mov_rax_rva64(0x32F8)
            a.mov_reg_reg(R8, RAX)
            a.mov_reg_reg(R9, R12)
            a.lea_reg_rva(RAX, 0x3200)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3148)  # &HandlerData
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3150)  # &EstFrame
            a.mov_rsp_off_reg(0x30, RAX)
            a.lea_reg_rva(RAX, 0x3700)  # &CtxPtrs
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])

            # Assert 1: EstFrame == RBX (body RSP, NOT post-unwind caller RSP!)
            a.mov_rax_rva64(0x3150)
            a.cmp_rax_reg(RBX)
            a.jz("est_frame_ok")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("unwind_probe_epilog")
            a.label("est_frame_ok")

            # Assert 2: CtxPtrs.FloatingContext[6 /*XMM6*/] (+0x30) == RBX + 0x30
            a.mov_rax_rva64(0x3730)
            a.emit(b"\x48\x8D\x4B\x30")  # lea rcx, [rbx+0x30]
            a.cmp_rax_reg(RCX)
            a.jz("xmm6_ptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("unwind_probe_epilog")
            a.label("xmm6_ptr_ok")

            # Assert 3: CtxPtrs.IntegerContext[3 /*RBX*/] (+0x80 + 3*8 = +0x98) == RBX + 0x48
            a.mov_rax_rva64(0x3798)
            a.emit(b"\x48\x8D\x4B\x48")  # lea rcx, [rbx+0x48]
            a.cmp_rax_reg(RCX)
            a.jz("rbx_ptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("unwind_probe_epilog")
            a.label("rbx_ptr_ok")

            # Assert 4: CtxPtrs.IntegerContext[12 /*R12*/] (+0x80 + 12*8 = +0xE0) == RBX + 0x50
            a.mov_rax_rva64(0x37E0)
            a.emit(b"\x48\x8D\x4B\x50")  # lea rcx, [rbx+0x50]
            a.cmp_rax_reg(RCX)
            a.jz("r12_ptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E14)
            a.jmp_label("unwind_probe_epilog")
            a.label("r12_ptr_ok")
            a.xor_reg_reg(RAX)

            a.label("unwind_probe_epilog")
            a.add_rsp(0x48)
            a.pop_reg(RBX)
            a.pop_reg(R12)
            a.ret()
            a.label("unwind_probe_end")
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            p_len = a.labels["unwind_probe_prolog_end"] - a.labels["unwind_probe_begin"]
            assert p_len == 12
            # UNWIND_CODEs in reverse prolog order:
            # 1) off=12: UWOP_SAVE_XMM128 (op=8, info=6 -> 0x68), scaled offset = 0x30 / 16 = 3
            # 2) off=7:  UWOP_ALLOC_SMALL 0x48 ((8*8+8)=0x48 -> op=2, info=8 -> 0x82)
            # 3) off=3:  UWOP_PUSH_NONVOL RBX (op=0, info=3 -> 0x30)
            # 4) off=2:  UWOP_PUSH_NONVOL R12 (op=0, info=12 -> 0xC0)
            # Total CountOfCodes = 5 (2 for SAVE_XMM128 + 1 + 1 + 1)
            unw = bytearray()
            unw += struct.pack("<BBBB", 0x01, p_len, 5, 0)
            unw += struct.pack("<BBH", 12, 0x68, 3)
            unw += struct.pack("<BBBBBB", 7, 0x82, 3, 0x30, 2, 0xC0)
            return bytes(unw), [(a.labels["unwind_probe_begin"], a.labels["unwind_probe_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
