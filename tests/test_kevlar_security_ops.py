#!/usr/bin/env python3
"""Unit tests for KEVLAR security ops: SDDL, ACL/SD helpers, token handles, logon callbacks."""
from __future__ import annotations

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


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw)


def _put_us(buf: bytearray, us_off: int, str_rva: int, byte_len: int) -> None:
    struct.pack_into("<HHIIQ", buf, us_off, byte_len, byte_len + 2, 0, 0, str_rva)


def _emit_us_at(a: Asm64, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)


def _emit_fail_if_ne_eax(a: Asm64, expected: int, step: int, epilog: str) -> None:
    ok = f"_eq_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(expected & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _emit_fail_if_ne_rax(a: Asm64, expected: int, step: int, epilog: str) -> None:
    a.mov_reg_imm64(R15, expected)
    ok = f"_eq64_{step}_{len(a.buf)}"
    a.cmp_rax_reg(R15)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _emit_cmp_mem_dword(a: Asm64, base_reg: int, disp: int, expected: int, step: int, epilog: str) -> None:
    """Load DWORD [base_reg + disp] into EAX and compare to expected."""
    if base_reg == RAX:
        raise ValueError("base_reg cannot be RAX")
    rex_prefix = b"\x41" if base_reg >= 8 else b""
    rm = base_reg & 7
    if disp == 0 and rm != 5:
        if rm == 4:
            a.emit(rex_prefix + bytes([0x8B, 0x04, 0x24]))
        else:
            a.emit(rex_prefix + bytes([0x8B, rm]))
    elif -128 <= disp <= 127:
        if rm == 4:
            a.emit(rex_prefix + bytes([0x8B, 0x44, 0x24, disp & 0xFF]))
        else:
            a.emit(rex_prefix + bytes([0x8B, 0x40 | rm, disp & 0xFF]))
    else:
        if rm == 4:
            a.emit(rex_prefix + bytes([0x8B, 0x84, 0x24]) + struct.pack("<i", disp))
        else:
            a.emit(rex_prefix + bytes([0x8B, 0x80 | rm]) + struct.pack("<i", disp))
    _emit_fail_if_ne_eax(a, expected, step, epilog)


def _emit_load_byte_rax(a: Asm64, base_reg: int, disp: int) -> None:
    rex = 0x40 | (0x01 if base_reg >= 8 else 0)
    rm = base_reg & 7
    sib = b"\x24" if rm == 4 else b""
    a.emit(bytes([rex, 0x0F, 0xB6, 0x80 | rm]) + sib + struct.pack("<i", disp))


def _emit_load_qword_rax(a: Asm64, base_reg: int, disp: int) -> None:
    rex = 0x48 | (0x01 if base_reg >= 8 else 0)
    rm = base_reg & 7
    sib = b"\x24" if rm == 4 else b""
    a.emit(bytes([rex, 0x8B, 0x80 | rm]) + sib + struct.pack("<i", disp))


def _emit_load_dword_rax(a: Asm64, base_reg: int, disp: int) -> None:
    rex_prefix = b"\x41" if base_reg >= 8 else b""
    rm = base_reg & 7
    sib = b"\x24" if rm == 4 else b""
    a.emit(rex_prefix + bytes([0x8B, 0x80 | rm]) + sib + struct.pack("<i", disp))


def _emit_mov_rax_ptr_rax_disp(a: Asm64, disp: int) -> None:
    a.emit(b"\x48\x8B\x80" + struct.pack("<i", disp))


def _emit_mov_eax_ptr_rax_disp(a: Asm64, disp: int) -> None:
    a.emit(b"\x8B\x80" + struct.pack("<i", disp))


def _emit_mov_zx_eax_byte_rax_disp(a: Asm64, disp: int) -> None:
    a.emit(b"\x0F\xB6\x80" + struct.pack("<i", disp))


def _emit_mov_zx_eax_word_rax_disp(a: Asm64, disp: int) -> None:
    a.emit(b"\x0F\xB7\x80" + struct.pack("<i", disp))


def _emit_sub_rax_reg(a: Asm64, reg: int) -> None:
    rex = 0x48 | (0x04 if reg >= 8 else 0)
    a.emit(bytes([rex, 0x29, 0xC0 | ((reg & 7) << 3)]))


def _emit_mov_rva32_imm(a: Asm64, target_rva: int, imm: int) -> None:
    a.emit(b"\xC7\x05" + struct.pack("<iI", target_rva - (a.rva + 10), imm & 0xFFFFFFFF))


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSecurityOps(KevlarTestBase):
    def _assert_ok(self, summary: dict) -> None:
        self.assertTrue(summary.get("driver_entry_completed"), summary)
        self.assertEqual(summary.get("driver_entry_status"), "0x0", summary)

    def test_sddl_roundtrip_and_access_check(self) -> None:
        imports = [
            "SeConvertStringSecurityDescriptorToSecurityDescriptor",
            "RtlValidRelativeSecurityDescriptor",
            "RtlGetDaclSecurityDescriptor",
            "RtlGetSaclSecurityDescriptor",
            "SeAccessCheck",
            "ExFreePool",
        ]

        data = bytearray(0x1000)
        s_main = "O:SYG:SYD:P(A;OICI;GA;;;SY)(A;;GRGX;;;BA)(A;;0x120089;;;WD)S:P(ML;;NW;;;LW)"
        s_oa = "D:(OA;;CC;{00112233-4455-6677-8899-aabbccddeeff};;S-1-5-21-100-200-300-500)"
        s_od = "D:(OD;;WP;{11111111-2222-3333-4444-555555555555};;AC)"
        s_wk = "O:DUG:RCD:(A;;KR;;;AC)(A;;RC;;;SI)(A;;RC;;;HI)(A;;RC;;;ME)S:(ML;;NW;;;LW)"
        s_bad_dup = "O:SYO:BA"
        s_bad_syn = "D:(A;;GA;;;SY"
        s_io = "D:(A;IO;GA;;;BA)(A;;0x1;;;SY)"

        off = 0x200
        l_main = _put_wstr(data, off, s_main); off_main = off; off += 0x140
        l_oa = _put_wstr(data, off, s_oa); off_oa = off; off += 0x140
        l_od = _put_wstr(data, off, s_od); off_od = off; off += 0x140
        l_wk = _put_wstr(data, off, s_wk); off_wk = off; off += 0x140
        l_dup = _put_wstr(data, off, s_bad_dup); off_dup = off; off += 0x40
        l_syn = _put_wstr(data, off, s_bad_syn); off_syn = off; off += 0x40
        l_io = _put_wstr(data, off, s_io); off_io = off

        # GENERIC_MAPPING at data+0x080
        struct.pack_into("<IIII", data, 0x080, 0x00120089, 0x00120116, 0x001200A0, 0x001F01FF)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x80)

            # 1) Main SDDL conversion
            _emit_us_at(a, 0x3000, 0x3000 + off_main, l_main)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3020)
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)  # SD

            # Validate relative SD
            a.mov_reg_reg(RCX, R12)
            a.mov_rax_rva64(0x3028)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 0x0F)
            a.call_iat(iat["RtlValidRelativeSecurityDescriptor"])
            a.test_al_al()
            a.jnz("sd_valid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("sd_valid_ok")

            # Verify RtlGetDaclSecurityDescriptor -> Present=1, AceCount=3
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.lea_reg_rva(R8, 0x3038)
            a.lea_reg_rva(R9, 0x3040)
            a.call_iat(iat["RtlGetDaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3038)
            a.fail_if_zero(5, "epilog")
            _emit_mov_zx_eax_word_rax_disp(a, 4)  # AceCount
            _emit_fail_if_ne_eax(a, 3, 6, "epilog")

            # Verify RtlGetSaclSecurityDescriptor -> Present=1, AceCount=1
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.lea_reg_rva(R8, 0x3038)
            a.lea_reg_rva(R9, 0x3040)
            a.call_iat(iat["RtlGetSaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3038)
            a.fail_if_zero(8, "epilog")
            _emit_mov_zx_eax_word_rax_disp(a, 4)
            _emit_fail_if_ne_eax(a, 1, 9, "epilog")

            # SeAccessCheck on main SD with BA GRGX (0x00120089 | 0x001200A0 = 0x001200A9)
            # Also confirm *Privileges is zeroed (init to 0xDEAD first)
            a.mov_reg_imm64(RAX, 0xDEAD)
            a.mov_rva64_rax(0x3050)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x00120089)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # PreviouslyGrantedAccess = 0
            a.lea_reg_rva(RAX, 0x3050)
            a.mov_rsp_off_reg(0x28, RAX)  # &Privileges
            a.lea_reg_rva(RAX, 0x3080)
            a.mov_rsp_off_reg(0x30, RAX)  # GenericMapping
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)  # AccessMode = KernelMode
            a.lea_reg_rva(RAX, 0x3058)
            a.mov_rsp_off_reg(0x40, RAX)  # &GrantedAccess
            a.lea_reg_rva(RAX, 0x3060)
            a.mov_rsp_off_reg(0x48, RAX)  # &AccessStatus
            a.call_iat(iat["SeAccessCheck"])
            a.test_al_al()
            a.jnz("ac_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("ac_ok")
            a.mov_rax_rva64(0x3050)
            _emit_fail_if_ne_rax(a, 0, 11, "epilog")

            # Free main SD
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ExFreePool"])

            # 2) OA ACE -> AclRevision == 4
            _emit_us_at(a, 0x3000, 0x3000 + off_oa, l_oa)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.lea_reg_rva(R8, 0x3038)
            a.lea_reg_rva(R9, 0x3040)
            a.call_iat(iat["RtlGetDaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(0x3038)
            _emit_mov_zx_eax_byte_rax_disp(a, 0)  # AclRevision
            _emit_fail_if_ne_eax(a, 4, 14, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ExFreePool"])

            # 3) OD ACE -> AclRevision == 4
            _emit_us_at(a, 0x3000, 0x3000 + off_od, l_od)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x3030)
            a.lea_reg_rva(R8, 0x3038)
            a.lea_reg_rva(R9, 0x3040)
            a.call_iat(iat["RtlGetDaclSecurityDescriptor"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(0x3038)
            _emit_mov_zx_eax_byte_rax_disp(a, 0)
            _emit_fail_if_ne_eax(a, 4, 17, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ExFreePool"])

            # 4) Well-known SIDs: DU, RC, AC, SI, HI, ME, LW
            _emit_us_at(a, 0x3000, 0x3000 + off_wk, l_wk)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ExFreePool"])

            # 5) Negative: bad revision -> 0xC0000058
            _emit_us_at(a, 0x3000, 0x3000 + off_main, l_main)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 2)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            _emit_fail_if_ne_eax(a, 0xC0000058, 19, "epilog")

            # 6) Negative: duplicate section -> 0xC000000D
            _emit_us_at(a, 0x3000, 0x3000 + off_dup, l_dup)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 20, "epilog")

            # 7) Negative: bad syntax -> 0xC000000D
            _emit_us_at(a, 0x3000, 0x3000 + off_syn, l_syn)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 21, "epilog")

            # 8) SeAccessCheck skips INHERIT_ONLY_ACE (IO) for BA; asking 0x2 must fail!
            _emit_us_at(a, 0x3000, 0x3000 + off_io, l_io)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, 0x3020)
            a.lea_reg_rva(R9, 0x3028)
            a.call_iat(iat["SeConvertStringSecurityDescriptorToSecurityDescriptor"])
            a.fail_if_nonzero_eax(22, "epilog")
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x2)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3080)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.lea_reg_rva(RAX, 0x3058)
            a.mov_rsp_off_reg(0x40, RAX)
            a.lea_reg_rva(RAX, 0x3060)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["SeAccessCheck"])
            a.test_al_al()
            a.jz("io_skip_ok")
            a.mov_reg_imm64(RAX, 0xC0000F17)
            a.jmp_label("epilog")
            a.label("io_skip_ok")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ExFreePool"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x80)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_sec_sddl_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="sec_sddl.sys")
        self._assert_ok(summary)

    def test_acl_mandatory_generic_mask_and_sd_info(self) -> None:
        imports = [
            "RtlCreateAcl",
            "RtlAddMandatoryAce",
            "RtlQueryInformationAcl",
            "RtlGetAce",
            "RtlMapGenericMask",
            "SeSetSecurityDescriptorInfo",
            "ZwQuerySecurityObject",
            "RtlValidRelativeSecurityDescriptor",
            "ExFreePool",
        ]

        data = bytearray(0x1000)
        # S-1-16-4096 (Low Mandatory Level) at data+0x080 (12 bytes)
        data[0x080 : 0x08C] = bytes([1, 1, 0, 0, 0, 0, 0, 16]) + struct.pack("<I", 0x1000)
        # Non-label SID S-1-5-18 at data+0x0A0 (12 bytes)
        data[0x0A0 : 0x0AC] = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)
        # GENERIC_MAPPING at data+0x0C0
        struct.pack_into("<IIII", data, 0x0C0, 0x00120089, 0x00120116, 0x001200A0, 0x001F01FF)
        # Old self-relative SD at data+0x100 (20B header + 12B owner S-1-5-18 = 32B)
        struct.pack_into("<BBHIIII", data, 0x100, 1, 0, 0x8000, 20, 0, 0, 0)
        data[0x114 : 0x120] = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)
        # Mod self-relative SD at data+0x140 (20B header + 12B group S-1-5-32-544? Use S-1-5-18 len 12)
        struct.pack_into("<BBHIIII", data, 0x140, 1, 0, 0x8000, 0, 20, 0, 0)
        data[0x154 : 0x160] = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x70)

            # 1) Create ACL (64 B) at 0x3200
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 64)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlCreateAcl"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Add mandatory label ACE: Windows x64 ABI (Acl, Rev=2, Flags=0, LabelSid, AceType=0x11, Policy=1)
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 2)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3080)
            a.mov_reg_imm64(RAX, 0x11)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["RtlAddMandatoryAce"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Query ACL revision (class 1) -> 2
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3010)
            a.mov_reg_imm64(R8, 4)
            a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["RtlQueryInformationAcl"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_rva(R12, 0x3010)
            _emit_cmp_mem_dword(a, R12, 0, 2, 4, "epilog")

            # Query ACL size (class 2) -> AceCount=1, InUse=28, Free=36
            a.lea_reg_rva(RCX, 0x3200)
            a.lea_reg_rva(RDX, 0x3010)
            a.mov_reg_imm64(R8, 12)
            a.mov_reg_imm64(R9, 2)
            a.call_iat(iat["RtlQueryInformationAcl"])
            a.fail_if_nonzero_eax(5, "epilog")
            _emit_cmp_mem_dword(a, R12, 0, 1, 6, "epilog")
            _emit_cmp_mem_dword(a, R12, 4, 28, 7, "epilog")
            _emit_cmp_mem_dword(a, R12, 8, 36, 8, "epilog")

            # RtlGetAce(acl, 0, &ace) -> ace == 0x3208, AceType == 0x11
            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3020)
            a.call_iat(iat["RtlGetAce"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3020)
            a.lea_reg_rva(R13, 0x3208)
            a.cmp_rax_reg(R13)
            a.jz("ace_ptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("ace_ptr_ok")
            _emit_mov_zx_eax_byte_rax_disp(a, 0)
            _emit_fail_if_ne_eax(a, 0x11, 11, "epilog")

            # Negative: wrong AceType -> 0xC000000D
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 2)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3080)
            a.mov_reg_imm64(RAX, 0x00)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["RtlAddMandatoryAce"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 12, "epilog")

            # Negative: non-label SID -> 0xC0000078
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 2)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x30A0)
            a.mov_reg_imm64(RAX, 0x11)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["RtlAddMandatoryAce"])
            _emit_fail_if_ne_eax(a, 0xC0000078, 13, "epilog")

            # Negative: ACL too small -> 0xC0000099
            a.lea_reg_rva(RCX, 0x3280)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["RtlCreateAcl"])
            a.fail_if_nonzero_eax(14, "epilog")
            a.lea_reg_rva(RCX, 0x3280)
            a.mov_reg_imm64(RDX, 2)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3080)
            a.mov_reg_imm64(RAX, 0x11)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["RtlAddMandatoryAce"])
            _emit_fail_if_ne_eax(a, 0xC0000099, 15, "epilog")

            # 2) RtlMapGenericMask: GENERIC_READ|GENERIC_WRITE -> 0x0012019F (top 4 bits cleared)
            _emit_mov_rva32_imm(a, 0x3030, 0xC0000000)
            a.lea_reg_rva(RCX, 0x3030)
            a.lea_reg_rva(RDX, 0x30C0)
            a.call_iat(iat["RtlMapGenericMask"])
            a.lea_reg_rva(R12, 0x3030)
            _emit_cmp_mem_dword(a, R12, 0, 0x0012019F, 16, "epilog")

            # 3) SeSetSecurityDescriptorInfo (SecurityInformation is a POINTER!)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rva64_rax(0x3040)  # *ObjectsSecurityDescriptor = old SD
            _emit_mov_rva32_imm(a, 0x3048, 0x02)  # GROUP_SECURITY_INFORMATION
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3048)
            a.lea_reg_rva(R8, 0x3140)
            a.lea_reg_rva(R9, 0x3040)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x30C0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["SeSetSecurityDescriptorInfo"])
            a.fail_if_nonzero_eax(17, "epilog")
            a.mov_rax_rva64(0x3040)
            a.lea_reg_rva(R13, 0x3100)
            a.cmp_rax_reg(R13)
            a.jnz("new_sd_ok")
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label("new_sd_ok")
            a.mov_reg_reg(R14, RAX)
            # Old SD at 0x3100 must remain untouched (OwnerOff == 20, GroupOff == 0)
            _emit_cmp_mem_dword(a, R13, 4, 20, 19, "epilog")
            _emit_cmp_mem_dword(a, R13, 8, 0, 20, "epilog")
            # New SD must be valid self-relative with Owner+Group
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 44)
            a.mov_reg_imm64(R8, 0x03)
            a.call_iat(iat["RtlValidRelativeSecurityDescriptor"])
            a.test_al_al()
            a.jnz("merged_sd_ok")
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label("merged_sd_ok")
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["ExFreePool"])

            # Negative: NULL ModificationDescriptor with GROUP_SECURITY_INFORMATION -> 0xC000000D
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3048)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3040)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x30C0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["SeSetSecurityDescriptorInfo"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 21, "epilog")

            # 4) ZwQuerySecurityObject: length probe then valid SD + bad LengthNeeded
            a.mov_reg_imm64(RCX, 0x1234)
            a.mov_reg_imm64(RDX, 0x17)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0xDEAD0000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQuerySecurityObject"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 24, "epilog")

            a.mov_reg_imm64(RCX, 0x1234)
            a.mov_reg_imm64(RDX, 0x17)  # OWNER | GROUP | DACL | LABEL
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3050)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQuerySecurityObject"])
            _emit_fail_if_ne_eax(a, 0xC0000023, 22, "epilog")

            a.mov_reg_imm64(RCX, 0x1234)
            a.mov_reg_imm64(RDX, 0x17)
            a.lea_reg_rva(R8, 0x3300)
            a.lea_reg_rva(R12, 0x3050)
            _emit_load_dword_rax(a, R12, 0)
            a.mov_reg_reg(R9, RAX)
            a.lea_reg_rva(RAX, 0x3050)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQuerySecurityObject"])
            a.fail_if_nonzero_eax(23, "epilog")

            a.lea_reg_rva(RCX, 0x3300)
            _emit_load_dword_rax(a, R12, 0)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 0x07)
            a.call_iat(iat["RtlValidRelativeSecurityDescriptor"])
            a.test_al_al()
            a.jnz("qso_ok")
            a.mov_reg_imm64(RAX, 0xC0000F18)
            a.jmp_label("epilog")
            a.label("qso_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_sec_acl_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="sec_acl.sys")
        self._assert_ok(summary)

    def test_token_handles_query_and_impersonation(self) -> None:
        imports = [
            "ZwOpenProcessTokenEx",
            "ObReferenceObjectByHandle",
            "SeTokenObjectType",
            "PsProcessType",
            "ZwQueryInformationToken",
            "ZwClose",
            "ZwOpenThreadTokenEx",
            "PsReferenceImpersonationToken",
        ]

        data = bytearray(0x1000)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)

            # 1) ZwOpenProcessTokenEx(-1, 0x20008, OBJ_KERNEL_HANDLE, &hTok)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_imm64(RDX, 0x00020008)
            a.mov_reg_imm64(R8, 0x200)
            a.lea_reg_rva(R9, 0x3000)
            a.call_iat(iat["ZwOpenProcessTokenEx"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(R12, RAX)  # hTok

            # Verify kernel handle bit 63 set
            a.mov_reg_imm64(R15, 0x8000000000000000)
            a.emit(b"\x4C\x85\xFC")  # test r12, r15
            a.jnz("kbit_ok")
            a.mov_reg_imm64(RAX, 0xC0000F02)
            a.jmp_label("epilog")
            a.label("kbit_ok")

            # 2) ObReferenceObjectByHandle match SeTokenObjectType
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 8)
            a.mov_reg_imm64(RAX, 0)
            a.emit(b"\x4C\x8B\x05" + struct.pack("<i", iat["SeTokenObjectType"] - (a.rva + 7)))
            _emit_mov_rax_ptr_rax_disp(a, 0) if False else None
            # *SeTokenObjectType is dereferenced by ObReferenceObjectByHandle via DoesObOpMatchType
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3008)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(0x3008)
            a.fail_if_zero(4, "epilog")

            # 3) ObReferenceObjectByHandle mismatch PsProcessType -> 0xC0000024
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 8)
            a.emit(b"\x4C\x8B\x05" + struct.pack("<i", iat["PsProcessType"] - (a.rva + 7)))
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3008)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _emit_fail_if_ne_eax(a, 0xC0000024, 5, "epilog")

            # 4) ZwQueryInformationToken class 1 (TokenUser): length probe + rebased pointer check
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            _emit_fail_if_ne_eax(a, 0xC0000023, 6, "epilog")

            a.lea_reg_rva(R13, 0x3100)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(7, "epilog")
            # Rebased Sid pointer == 0x3100 + 16
            _emit_load_qword_rax(a, R13, 0)
            a.lea_reg_rva(R15, 0x3110)
            a.cmp_rax_reg(R15)
            a.jz("tu_rebase_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("tu_rebase_ok")

            # Class 3 (TokenPrivileges)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 3)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(9, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 5, 10, "epilog")

            # Class 8 (TokenType == 1)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 8)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(11, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 1, 12, "epilog")

            # Class 17 (TokenOrigin == LUID{0x3E7, 0})
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 17)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(13, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 0x3E7, 14, "epilog")

            # Class 18 (TokenElevationType == 2)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 18)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(15, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 2, 16, "epilog")

            # Class 20 (TokenElevation == 1)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 20)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(17, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 1, 18, "epilog")

            # Class 25 (TokenIntegrityLevel): rebased pointer == 0x3110
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 25)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(19, "epilog")
            _emit_load_qword_rax(a, R13, 0)
            a.lea_reg_rva(R15, 0x3110)
            a.cmp_rax_reg(R15)
            a.jz("il_rebase_ok")
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label("il_rebase_ok")

            # Class 27 (TokenMandatoryPolicy == 1)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 27)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            a.fail_if_nonzero_eax(21, "epilog")
            _emit_cmp_mem_dword(a, R13, 0, 1, 22, "epilog")

            # 5) ZwClose invalidates handle -> subsequent ZwQueryInformationToken returns 0xC0000008
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            a.fail_if_nonzero_eax(23, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 8)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_imm64(R9, 0x80)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationToken"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 24, "epilog")

            # 6) ZwOpenThreadTokenEx(-2, ...) -> 0xC000007C
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFE)
            a.mov_reg_imm64(RDX, 8)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwOpenThreadTokenEx"])
            _emit_fail_if_ne_eax(a, 0xC000007C, 25, "epilog")

            # 7) PsReferenceImpersonationToken -> nullptr, outs zeroed
            a.mov_reg_imm64(RAX, 0xFF)
            a.mov_rva64_rax(0x3020)
            a.mov_rva64_rax(0x3028)
            a.mov_rva64_rax(0x3030)
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x3020)
            a.lea_reg_rva(R8, 0x3028)
            a.lea_reg_rva(R9, 0x3030)
            a.call_iat(iat["PsReferenceImpersonationToken"])
            _emit_fail_if_ne_rax(a, 0, 26, "epilog")
            a.lea_reg_rva(R14, 0x3030)
            _emit_cmp_mem_dword(a, R14, 0, 0, 27, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_sec_tok_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="sec_tok.sys")
        self._assert_ok(summary)

    def test_logon_session_terminated_routines(self) -> None:
        imports = [
            "SeRegisterLogonSessionTerminatedRoutine",
            "SeUnregisterLogonSessionTerminatedRoutine",
            "SeRegisterLogonSessionTerminatedRoutineEx",
            "SeUnregisterLogonSessionTerminatedRoutineEx",
        ]

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.sub_rsp(0x48)

            # Null callback -> 0xC000000D
            a.xor_reg_reg(RCX)
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutine"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 1, "epilog")
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutineEx"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 2, "epilog")

            # Idempotent register / unregister (non-Ex)
            a.lea_reg_label(RCX, "dummy_cb")
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutine"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_label(RCX, "dummy_cb")
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutine"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_label(RCX, "dummy_cb")
            a.call_iat(iat["SeUnregisterLogonSessionTerminatedRoutine"])
            a.fail_if_nonzero_eax(5, "epilog")
            # Second unregister -> 0xC0000225
            a.lea_reg_label(RCX, "dummy_cb")
            a.call_iat(iat["SeUnregisterLogonSessionTerminatedRoutine"])
            _emit_fail_if_ne_eax(a, 0xC0000225, 6, "epilog")

            # Idempotent register / exact context unregister (Ex)
            a.lea_reg_label(RCX, "dummy_cb")
            a.mov_reg_imm64(RDX, 0x1122)
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutineEx"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.lea_reg_label(RCX, "dummy_cb")
            a.mov_reg_imm64(RDX, 0x1122)
            a.call_iat(iat["SeRegisterLogonSessionTerminatedRoutineEx"])
            a.fail_if_nonzero_eax(8, "epilog")
            # Wrong context -> 0xC0000225
            a.lea_reg_label(RCX, "dummy_cb")
            a.mov_reg_imm64(RDX, 0x3344)
            a.call_iat(iat["SeUnregisterLogonSessionTerminatedRoutineEx"])
            _emit_fail_if_ne_eax(a, 0xC0000225, 9, "epilog")
            # Exact match -> 0
            a.lea_reg_label(RCX, "dummy_cb")
            a.mov_reg_imm64(RDX, 0x1122)
            a.call_iat(iat["SeUnregisterLogonSessionTerminatedRoutineEx"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.ret()

            a.label("dummy_cb")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build)
        with tempfile.TemporaryDirectory(prefix="kevlar_sec_logon_") as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="sec_logon.sys")
        self._assert_ok(summary)


if __name__ == "__main__":
    unittest.main()
