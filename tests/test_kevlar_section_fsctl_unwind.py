#!/usr/bin/env python3
"""Adversarial unit tests for read-only section protection, ZwFsControlFile isolation, MADT CPU parity, registry header probes, and RtlVirtualUnwind handler flags."""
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _emit_init_oa(a: Asm64, oa_rva: int, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)

    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, 0x40)  # OBJ_CASE_INSENSITIVE
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSectionFsctlUnwind(KevlarTestBase):
    def test_section_readonly_protection_fsctl_and_madt_cpu_parity(self) -> None:
        imports = [
            "HalAcpiGetTableEx",
            "ZwOpenSection",
            "ZwMapViewOfSection",
            "ZwUnmapViewOfSection",
            "ZwFsControlFile",
            "ZwCreateKey",
            "ZwSetValueKey",
            "ZwQueryValueKey",
            "ZwClose",
        ]

        data_init = bytearray(0x600)
        len_kdll, _ = _put_wstr(data_init, 0x100, "\\KnownDlls\\ntdll.dll")
        len_phys, _ = _put_wstr(data_init, 0x160, "\\Device\\PhysicalMemory")
        len_rkey, _ = _put_wstr(data_init, 0x1C0, "\\Registry\\Machine\\SOFTWARE\\KevlarValProbe")
        len_vnam, _ = _put_wstr(data_init, 0x240, "ProbeDw")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x70)

            # 1) HalAcpiGetTableEx(0, 'APIC'=0x43495041, 0, 0) under --cpus 6 must have Length == 44 + 6*8 + 12 == 104!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x43495041)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["HalAcpiGetTableEx"])
            a.fail_if_zero(1, "epilog")
            a.emit(b"\x8B\x40\x04")  # mov eax, [rax+4] (Header.Length)
            a.cmp_eax_imm32(104)
            a.jz("madt_len_ok")
            a.mov_reg_imm64(RAX, 0xC0000E51)
            a.jmp_label("epilog")
            a.label("madt_len_ok")

            # 2) Open \KnownDlls\ntdll.dll read-only (SECTION_MAP_READ = 0x0004)
            _emit_init_oa(a, 0x3300, 0x3340, 0x3100, len_kdll)
            a.lea_reg_rva(RCX, 0x3350)  # &SecH
            a.mov_reg_imm64(RDX, 0x0004)
            a.lea_reg_rva(R8, 0x3300)
            a.call_iat(iat["ZwOpenSection"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Mapping with PAGE_READWRITE (0x04) MUST fail with STATUS_SECTION_PROTECTION (0xC000004E)!
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3360)  # BaseVa = 0
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3368)  # ViewSize = 0x1000
            a.mov_rax_rva64(0x3350)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, 0x3360)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3368)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 0x04)  # PAGE_READWRITE
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            a.cmp_eax_imm32(0xC000004E)
            a.jz("sec_prot_ok")
            a.mov_reg_imm64(RAX, 0xC0000E52)
            a.jmp_label("epilog")
            a.label("sec_prot_ok")

            # Mapping with PAGE_READONLY (0x02) succeeds and sees "MZ" (0x5A4D)!
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3360)
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3368)
            a.mov_rax_rva64(0x3350)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, 0x3360)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3368)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 0x02)  # PAGE_READONLY
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3360)
            a.emit(b"\x0F\xB7\x00")  # movzx eax, word ptr [rax]
            a.cmp_eax_imm32(0x5A4D)
            a.jz("mz_ro_ok")
            a.mov_reg_imm64(RAX, 0xC0000E53)
            a.jmp_label("epilog")
            a.label("mz_ro_ok")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(RDX, RAX)
            a.call_iat(iat["ZwUnmapViewOfSection"])

            # 3) \Device\PhysicalMemory blocks SECTION_MAP_WRITE (0x0002 -> 0xC0000022), allows SECTION_MAP_READ at offset > 64 KB!
            _emit_init_oa(a, 0x3300, 0x3340, 0x3160, len_phys)
            a.lea_reg_rva(RCX, 0x3358)
            a.mov_reg_imm64(RDX, 0x0002)
            a.lea_reg_rva(R8, 0x3300)
            a.call_iat(iat["ZwOpenSection"])
            a.cmp_eax_imm32(0xC0000022)
            a.jz("phys_wr_blocked")
            a.mov_reg_imm64(RAX, 0xC0000E54)
            a.jmp_label("epilog")
            a.label("phys_wr_blocked")

            a.lea_reg_rva(RCX, 0x3358)
            a.mov_reg_imm64(RDX, 0x0004)
            a.lea_reg_rva(R8, 0x3300)
            a.call_iat(iat["ZwOpenSection"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3360)
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3368)
            a.mov_reg_imm64(RAX, 0x20000)  # Offset 128 KB (> 64 KB default!)
            a.mov_rva64_rax(0x3370)
            a.mov_rax_rva64(0x3358)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R8, 0x3360)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3368)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, R9)
            a.mov_reg_imm64(RAX, 0x02)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwMapViewOfSection"])
            a.fail_if_nonzero_eax(5, "epilog")

            # 4) ZwFsControlFile on non-guest handle returns STATUS_INVALID_DEVICE_REQUEST (0xC0000010)!
            a.mov_reg_imm64(RCX, 0x1234)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3380)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x00090000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_rsp_off_reg(0x40, RAX)
            a.mov_rsp_off_reg(0x48, RAX)
            a.call_iat(iat["ZwFsControlFile"])
            a.cmp_eax_imm32(0xC0000010)
            a.jz("fsctl_isolated_ok")
            a.mov_reg_imm64(RAX, 0xC0000E55)
            a.jmp_label("epilog")
            a.label("fsctl_isolated_ok")

            # 5) ZwQueryValueKey header probe (12 B for 16 B KeyValuePartialInformation) -> STATUS_BUFFER_OVERFLOW (0x80000005)
            # with populated Type=4 and DataLength=4, plus KeyValuePartialInformationAlign64 (Class=4)!
            _emit_init_oa(a, 0x3300, 0x3340, 0x31C0, len_rkey)
            a.lea_reg_rva(RCX, 0x3390)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3300)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.lea_reg_rva(RAX, 0x3398)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(6, "epilog")

            a.mov_reg_imm64(RAX, (len_vnam & 0xFFFF) | (((len_vnam + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x33A0)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rva64_rax(0x33A8)
            a.mov_reg_imm64(RAX, 0x12345678)
            a.mov_rva64_rax(0x33B0)

            a.mov_rax_rva64(0x3390)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x33A0)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)  # REG_DWORD
            a.lea_reg_rva(RAX, 0x33B0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.fail_if_nonzero_eax(7, "epilog")

            # Query Class=2 with Length=12 (fixed header size) -> must return 0x80000005 and fill Type=4, DataLength=4!
            a.mov_rax_rva64(0x3390)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x33A0)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3400)
            a.mov_reg_imm64(RAX, 12)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x33F0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            a.cmp_eax_imm32(0x80000005)
            a.jz("reg_overflow_st_ok")
            a.mov_reg_imm64(RAX, 0xC0000E56)
            a.jmp_label("epilog")
            a.label("reg_overflow_st_ok")

            # Check Type ([0x3404] == 4) and DataLength ([0x3408] == 4)
            a.mov_rax_rva64(0x3404)
            a.mov_reg_imm64(RCX, 0x0000000400000004)
            a.cmp_rax_reg(RCX)
            a.jz("reg_hdr_filled_ok")
            a.mov_reg_imm64(RAX, 0xC0000E57)
            a.jmp_label("epilog")
            a.label("reg_hdr_filled_ok")

            # Query Class=4 (KeyValuePartialInformationAlign64) with Length=16 -> 0, Type=4, DataLength=4, Data=0x12345678!
            a.mov_rax_rva64(0x3390)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x33A0)
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_rva(R9, 0x3420)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x33F0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryValueKey"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x3428)  # Data at +8 in Align64
            a.cmp_eax_imm32(0x12345678)
            a.jz("align64_ok")
            a.mov_reg_imm64(RAX, 0xC0000E58)
            a.jmp_label("epilog")
            a.label("align64_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "6"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_rtl_virtual_unwind_nhandler_prolog_and_chained_ehandler(self) -> None:
        imports = [
            "RtlCaptureContext",
            "RtlLookupFunctionEntry",
            "RtlVirtualUnwind",
            "RtlZeroMemory",
            "__C_specific_handler",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["RtlCaptureContext"])

            a.lea_reg_label(RCX, "primary_fn_body")
            a.lea_reg_rva(RDX, 0x3010)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            # A) HandlerType == UNW_FLAG_NHANDLER (0) MUST return NULL even though UNW_FLAG_EHANDLER is set!
            a.xor_reg_reg(RCX)
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "primary_fn_body")
            a.mov_reg_reg(R9, R12)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jz("nhandler_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000E61)
            a.jmp_label("epilog")
            a.label("nhandler_null_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["RtlCaptureContext"])

            # B) HandlerType == UNW_FLAG_EHANDLER (1) when ControlPc is MID-PROLOG MUST return NULL!
            a.mov_reg_imm64(RCX, 1)
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "primary_fn_mid_prolog")
            a.mov_reg_reg(R9, R12)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.test_rax_rax()
            a.jz("mid_prolog_null_ok")
            a.mov_reg_imm64(RAX, 0xC0000E62)
            a.jmp_label("epilog")
            a.label("mid_prolog_null_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["RtlCaptureContext"])
            a.lea_reg_label(RCX, "chained_child_body")
            a.lea_reg_rva(RDX, 0x3010)
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupFunctionEntry"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)

            # C) HandlerType == UNW_FLAG_EHANDLER (1) on chained_child_body MUST return RootUnw's language handler!
            a.mov_reg_imm64(RCX, 1)
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_label(R8, "chained_child_body")
            a.mov_reg_reg(R9, RBX)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3020)
            a.mov_rsp_off_reg(0x30, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["RtlVirtualUnwind"])
            a.fail_if_zero(3, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("handler_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))

            a.label("primary_fn_begin")
            a.emit(b"\x53")
            a.label("primary_fn_mid_prolog")
            a.emit(b"\x48\x83\xEC\x20")
            a.label("primary_fn_prolog_end")
            a.label("primary_fn_body")
            a.emit(b"\x90\x90")
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            a.label("primary_fn_end")

            a.label("chained_child_begin")
            a.emit(b"\x48\x83\xEC\x10")
            a.label("chained_child_prolog_end")
            a.label("chained_child_body")
            a.emit(b"\x90\x90")
            a.add_rsp(0x10)
            a.jmp_label("primary_fn_body")
            a.label("chained_child_end")
            return 0x1000

        def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
            p_unw = struct.pack(
                "<BBBBBBBBII",
                0x09, 5, 2, 0,
                5, 0x32, 1, 0x30,
                a.labels["handler_thunk"],
                0,
            )
            c_unw_rva = unw_rva + 16
            c_unw = struct.pack(
                "<BBBBBBHIII",
                0x21, 4, 1, 0,
                4, 0x12, 0,
                a.labels["primary_fn_begin"],
                a.labels["primary_fn_end"],
                unw_rva,
            )
            pdata_entries = [
                (a.labels["primary_fn_begin"], a.labels["primary_fn_end"], unw_rva),
                (a.labels["chained_child_begin"], a.labels["chained_child_end"], c_unw_rva),
            ]
            return p_unw + c_unw, pdata_entries

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
