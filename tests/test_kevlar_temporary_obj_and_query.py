#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for permanent/temporary object lifecycle,
ObMakeTemporaryObject, ObIsKernelHandle, ObGetObjectType dispatch, handle-aware
ZwQueryObject, and directory listing of named sections."""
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
        R10,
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
        R10,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )

OBJ_PERMANENT_CI = 0x50  # OBJ_PERMANENT | OBJ_CASE_INSENSITIVE
OBJ_CASE_INSENSITIVE = 0x40
BASE_RVA = 0x3000


def _prolog(a: Asm64, stack_sz: int = 0x80) -> None:
    for r in (RBX, RSI, RDI, R12, R13, R14, R15):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x80) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R15, R14, R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0004000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _pack_oa(buf: bytearray, oa_off: int, us_off: int, str_off: int, nt_path: str, attrs: int) -> None:
    encoded = nt_path.encode("utf-16le")
    buf[str_off : str_off + len(encoded)] = encoded
    struct.pack_into("<HHI", buf, us_off, len(encoded), len(encoded) + 2, 0)
    struct.pack_into("<I", buf, oa_off, 0x30)
    struct.pack_into("<I", buf, oa_off + 0x18, attrs)


def _emit_fixup_oa(a: Asm64, oa_off: int, us_off: int, str_off: int) -> None:
    a.lea_reg_rva(R10, BASE_RVA + us_off)
    a.lea_reg_rva(RAX, BASE_RVA + str_off)
    a.emit(b"\x49\x89\x42\x08")  # mov [r10+8], rax
    a.lea_reg_rva(R10, BASE_RVA + oa_off)
    a.lea_reg_rva(RAX, BASE_RVA + us_off)
    a.emit(b"\x49\x89\x42\x10")  # mov [r10+0x10], rax


def _emit_check_us_ascii_ends_with(a: Asm64, us_rva: int, expected: str, step: int) -> None:
    enc = expected.encode("utf-16le")
    a.lea_reg_rva(R10, us_rva)
    # Check Length >= len(enc)
    a.emit(b"\x41\x0F\xB7\x02")  # movzx eax, word [r10]
    a.emit(b"\x3D" + struct.pack("<I", len(enc)))
    ok_len = f"_len_ok_{step}_{len(a.buf)}"
    a.jae(ok_len)
    a.mov_reg_imm64(RAX, 0xC0004000 + step)
    a.jmp_label("epilog")
    a.label(ok_len)
    # Load Buffer + (Length - len(enc)) into RSI, compare first & last wchar
    a.emit(b"\x49\x8B\x72\x08")  # mov rsi, [r10+8]
    a.emit(b"\x48\x01\xC6")      # add rsi, rax
    a.emit(b"\x48\x81\xEE" + struct.pack("<I", len(enc)))
    a.emit(b"\x0F\xB7\x06")      # movzx eax, word [rsi]
    _fail_if_ne_imm32(a, ord(expected[0]), step)
    a.emit(b"\x0F\xB7\x86" + struct.pack("<I", len(enc) - 2))
    _fail_if_ne_imm32(a, ord(expected[-1]), step)


def _emit_check_us_exact(a: Asm64, us_rva: int, expected: str, step: int) -> None:
    enc = expected.encode("utf-16le")
    a.lea_reg_rva(R10, us_rva)
    a.emit(b"\x41\x0F\xB7\x02")  # movzx eax, word [r10]
    _fail_if_ne_imm32(a, len(enc), step)
    a.emit(b"\x49\x8B\x72\x08")  # mov rsi, [r10+8]
    a.emit(b"\x0F\xB7\x06")      # movzx eax, word [rsi]
    _fail_if_ne_imm32(a, ord(expected[0]), step)
    a.emit(b"\x0F\xB7\x86" + struct.pack("<I", len(enc) - 2))
    _fail_if_ne_imm32(a, ord(expected[-1]), step)


class TestTemporaryObjAndQuery(KevlarTestBase):
    def test_permanent_section_query_and_zw_make_temporary(self) -> None:
        imports = [
            "ZwCreateSection",
            "ZwOpenSection",
            "ObReferenceObjectByHandle",
            "ObGetObjectType",
            "ObfDereferenceObject",
            "MmSectionObjectType",
            "ZwQueryObject",
            "ZwOpenDirectoryObject",
            "ZwQueryDirectoryObject",
            "ZwMakeTemporaryObject",
            "ZwClose",
        ]
        data = bytearray(0x1400)
        oa_sec, us_sec, str_sec = 0x000, 0x040, 0x060
        oa_dir, us_dir, str_dir = 0x0C0, 0x100, 0x120
        sec_h1, sec_h2, sec_h3, dir_h = 0x160, 0x168, 0x170, 0x178
        obj_out, max_sz, ret_len, ctx_off = 0x180, 0x188, 0x190, 0x198
        qbuf_off, dirbuf_off = 0x200, 0x400
        target_name_off = 0x1000
        _pack_oa(data, oa_sec, us_sec, str_sec, r"\Device\KevlarPermSec", OBJ_PERMANENT_CI)
        _pack_oa(data, oa_dir, us_dir, str_dir, r"\Device", OBJ_CASE_INSENSITIVE)
        struct.pack_into("<Q", data, max_sz, 0x10000)
        t_enc = "KevlarPermSec".encode("utf-16le")
        data[target_name_off : target_name_off + len(t_enc)] = t_enc

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            _emit_fixup_oa(a, oa_sec, us_sec, str_sec)
            _emit_fixup_oa(a, oa_dir, us_dir, str_dir)

            # ZwCreateSection(&sec_h1, 0xF001F, &oa_sec, &max_sz, PAGE_READWRITE, SEC_COMMIT, NULL)
            a.lea_reg_rva(RCX, BASE_RVA + sec_h1)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_sec)
            a.lea_reg_rva(R9, BASE_RVA + max_sz)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x08000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateSection"])
            _fail_if_ne_imm32(a, 0, 1)

            # Close creator handle; permanent section MUST stay openable.
            a.mov_rax_rva64(BASE_RVA + sec_h1)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            _fail_if_ne_imm32(a, 0, 2)

            # Re-open permanent section -> sec_h1
            a.lea_reg_rva(RCX, BASE_RVA + sec_h1)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_sec)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0, 3)
            a.mov_rax_rva64(BASE_RVA + sec_h1)
            a.mov_reg_reg(R12, RAX)

            # ObReferenceObjectByHandle -> check Flags == 0x12 and ObGetObjectType == *MmSectionObjectType
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + obj_out)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _fail_if_ne_imm32(a, 0, 4)
            a.mov_rax_rva64(BASE_RVA + obj_out)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x0F\xB6\x43\xEB")  # movzx eax, byte [rbx-0x15]
            _fail_if_ne_imm32(a, 0x12, 5)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ObGetObjectType"])
            a.mov_reg_reg(R13, RAX)
            a.mov_rax_rva64(iat["MmSectionObjectType"])
            a.emit(b"\x48\x8B\x00")      # mov rax, [rax]
            a.cmp_rax_reg(R13)
            a.jz("type_match")
            a.mov_reg_imm64(RAX, 0xC0004006)
            a.jmp_label("epilog")
            a.label("type_match")

            # ZwQueryObject(h, Basic=0) -> Attributes & 0x10 == 0x10
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 7)
            a.lea_reg_rva(R10, BASE_RVA + qbuf_off)
            a.emit(b"\x41\x8B\x02")
            a.emit(b"\x83\xE0\x10")
            _fail_if_ne_imm32(a, 0x10, 8)

            # ZwQueryObject(h, Name=1) -> ends with "KevlarPermSec"
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 9)
            _emit_check_us_ascii_ends_with(a, BASE_RVA + qbuf_off, "KevlarPermSec", 10)

            # ZwQueryObject(h, Type=2) -> "Section"
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 11)
            _emit_check_us_exact(a, BASE_RVA + qbuf_off, "Section", 12)

            # ZwOpenDirectoryObject(\Device) + ZwQueryDirectoryObject -> find "KevlarPermSec"
            a.lea_reg_rva(RCX, BASE_RVA + dir_h)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, BASE_RVA + oa_dir)
            a.call_iat(iat["ZwOpenDirectoryObject"])
            _fail_if_ne_imm32(a, 0, 13)
            a.mov_rax_rva64(BASE_RVA + dir_h)
            a.mov_reg_reg(R14, RAX)

            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, BASE_RVA + dirbuf_off)
            a.mov_reg_imm64(R8, 0xB00)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # RestartScan=0
            a.lea_reg_rva(RAX, BASE_RVA + ctx_off)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwQueryDirectoryObject"])
            a.emit(b"\x85\xC0")
            a.jcc_label(0x89, "dir_qok")  # jns dir_qok
            a.mov_reg_imm64(RAX, 0xC000400E)
            a.jmp_label("epilog")
            a.label("dir_qok")

            # Scan OBJECT_DIRECTORY_INFORMATION array (32B stride) for "KevlarPermSec"
            a.lea_reg_rva(R15, BASE_RVA + dirbuf_off)
            a.label("dir_loop")
            a.emit(b"\x41\x0F\xB7\x07")          # movzx eax, word [r15]
            a.emit(b"\x85\xC0")
            a.jnz("dir_nonempty")
            a.mov_reg_imm64(RAX, 0xC000400F)
            a.jmp_label("epilog")
            a.label("dir_nonempty")
            a.emit(b"\x3D" + struct.pack("<I", len(t_enc)))
            a.jnz("dir_next")
            a.emit(b"\x49\x8B\x77\x08")          # mov rsi, [r15+8]
            a.lea_reg_rva(RDI, BASE_RVA + target_name_off)
            a.mov_reg_imm64(RCX, len(t_enc))
            a.emit(b"\xF3\xA6")                  # repe cmpsb
            a.jz("dir_found")
            a.label("dir_next")
            a.emit(b"\x49\x83\xC7\x20")          # add r15, 0x20
            a.jmp_label("dir_loop")
            a.label("dir_found")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ZwClose"])

            # ZwMakeTemporaryObject(R12) -> clears _OBJECT_HEADER.Flags 0x10 and OBJ_PERMANENT
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwMakeTemporaryObject"])
            _fail_if_ne_imm32(a, 0, 16)
            a.emit(b"\x0F\xB6\x43\xEB")          # [rbx-0x15] == 0x02
            _fail_if_ne_imm32(a, 0x02, 17)

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 18)
            a.lea_reg_rva(R10, BASE_RVA + qbuf_off)
            a.emit(b"\x41\x8B\x02")
            a.emit(b"\x83\xE0\x10")
            _fail_if_ne_imm32(a, 0, 19)

            # While R12 is still open, ZwOpenSection MUST still succeed.
            a.lea_reg_rva(RCX, BASE_RVA + sec_h2)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_sec)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0, 20)
            a.mov_rax_rva64(BASE_RVA + sec_h2)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])

            # After last handle closes, ZwOpenSection MUST return 0xC0000034.
            a.lea_reg_rva(RCX, BASE_RVA + sec_h3)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_sec)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0xC0000034, 21)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_ob_make_temporary_precreate_section_and_type_mismatch(self) -> None:
        imports = [
            "ZwMakeTemporaryObject",
            "ZwOpenSection",
            "ObReferenceObjectByHandle",
            "ObMakeTemporaryObject",
            "ObfDereferenceObject",
            "PsProcessType",
            "ZwClose",
        ]
        data = bytearray(0x200)
        oa_off, us_off, str_off = 0x00, 0x40, 0x60
        sec_h1, sec_h2, obj_off = 0x120, 0x128, 0x130
        _pack_oa(data, oa_off, us_off, str_off, r"\Device\KevlarPreSec", OBJ_CASE_INSENSITIVE)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            _emit_fixup_oa(a, oa_off, us_off, str_off)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["ZwMakeTemporaryObject"])
            _fail_if_ne_imm32(a, 0xC0000008, 1)

            a.lea_reg_rva(RCX, BASE_RVA + sec_h1)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0, 2)
            a.mov_rax_rva64(BASE_RVA + sec_h1)
            a.mov_reg_reg(R12, RAX)

            # Type mismatch against *PsProcessType -> 0xC0000024
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.mov_rax_rva64(iat["PsProcessType"])
            a.emit(b"\x4C\x8B\x00")      # mov r8, [rax]
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + obj_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _fail_if_ne_imm32(a, 0xC0000024, 3)

            # Valid ref with NULL ObjectType -> Flags == 0x02
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + obj_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _fail_if_ne_imm32(a, 0, 4)
            a.mov_rax_rva64(BASE_RVA + obj_off)
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x0F\xB6\x43\xEB")
            _fail_if_ne_imm32(a, 0x02, 5)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ObMakeTemporaryObject"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])

            # Pre-created section must now be gone (0xC0000034).
            a.lea_reg_rva(RCX, BASE_RVA + sec_h2)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.call_iat(iat["ZwOpenSection"])
            _fail_if_ne_imm32(a, 0xC0000034, 6)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(
                Path(tmp),
                sys_bytes,
                extra_args=["--precreate-section", r"\Device\KevlarPreSec:0x10000"],
            )
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_event_dir_temporary_lifecycle_and_ob_is_kernel_handle(self) -> None:
        imports = [
            "ZwCreateEvent",
            "ZwOpenEvent",
            "ZwCreateDirectoryObject",
            "ZwOpenDirectoryObject",
            "ZwQueryObject",
            "ZwMakeTemporaryObject",
            "ObIsKernelHandle",
            "ZwClose",
        ]
        data = bytearray(0x600)
        oa_ev, us_ev, str_ev = 0x000, 0x040, 0x060
        oa_dir, us_dir, str_dir = 0x100, 0x140, 0x160
        ev_h, dir_h, tmp_h, ret_len = 0x1C0, 0x1C8, 0x1D0, 0x1D8
        qbuf_off = 0x200
        _pack_oa(data, oa_ev, us_ev, str_ev, r"\BaseNamedObjects\KevlarPermEv", OBJ_PERMANENT_CI)
        _pack_oa(data, oa_dir, us_dir, str_dir, r"\KevlarPermDir", OBJ_PERMANENT_CI)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            _emit_fixup_oa(a, oa_ev, us_ev, str_ev)
            _emit_fixup_oa(a, oa_dir, us_dir, str_dir)

            # Permanent event lifecycle + ZwQueryObject(Name=1, Type=2)
            a.lea_reg_rva(RCX, BASE_RVA + ev_h)
            a.mov_reg_imm64(RDX, 0x001F0003)
            a.lea_reg_rva(R8, BASE_RVA + oa_ev)
            a.xor_reg_reg(R9)  # NotificationEvent
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwCreateEvent"])
            _fail_if_ne_imm32(a, 0, 1)
            a.mov_rax_rva64(BASE_RVA + ev_h)
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 2)
            _emit_check_us_ascii_ends_with(a, BASE_RVA + qbuf_off, "KevlarPermEv", 3)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 4)
            _emit_check_us_exact(a, BASE_RVA + qbuf_off, "Event", 5)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwMakeTemporaryObject"])
            _fail_if_ne_imm32(a, 0, 6)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, BASE_RVA + tmp_h)
            a.mov_reg_imm64(RDX, 0x001F0003)
            a.lea_reg_rva(R8, BASE_RVA + oa_ev)
            a.call_iat(iat["ZwOpenEvent"])
            _fail_if_ne_imm32(a, 0xC0000034, 7)

            # Permanent directory lifecycle + ZwQueryObject(Type=2)
            a.lea_reg_rva(RCX, BASE_RVA + dir_h)
            a.mov_reg_imm64(RDX, 0x000F000F)
            a.lea_reg_rva(R8, BASE_RVA + oa_dir)
            a.call_iat(iat["ZwCreateDirectoryObject"])
            _fail_if_ne_imm32(a, 0, 8)
            a.mov_rax_rva64(BASE_RVA + dir_h)
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, BASE_RVA + qbuf_off)
            a.mov_reg_imm64(R9, 0x180)
            a.lea_reg_rva(RAX, BASE_RVA + ret_len)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryObject"])
            _fail_if_ne_imm32(a, 0, 9)
            _emit_check_us_exact(a, BASE_RVA + qbuf_off, "Directory", 10)

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ZwMakeTemporaryObject"])
            _fail_if_ne_imm32(a, 0, 11)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, BASE_RVA + tmp_h)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, BASE_RVA + oa_dir)
            a.call_iat(iat["ZwOpenDirectoryObject"])
            _fail_if_ne_imm32(a, 0xC0000034, 12)

            # ObIsKernelHandle boundary checks
            for idx, (val, expected) in enumerate(
                [
                    (0, 0),
                    (0x100, 0),
                    (0xFFFFFFFFFFFFFFFF, 0),
                    (0xFFFFFFFFFFFFFFFE, 0),
                    (0xFFFFFFFF80000120, 1),
                    (0x8000000000000180, 1),
                ],
                start=13,
            ):
                a.mov_reg_imm64(RCX, val)
                a.call_iat(iat["ObIsKernelHandle"])
                a.emit(b"\x0F\xB6\xC0")  # movzx eax, al
                _fail_if_ne_imm32(a, expected, idx)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
