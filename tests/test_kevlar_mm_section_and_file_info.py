#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for Stage 6 generic kernel fidelity:
1) _FILE_OBJECT hydration in ObReferenceObjectByHandle + handle-backed
   IoQueryFileInformation + real file/SEC_IMAGE MmCreateSection + kernel-space
   MmMapViewInSessionSpace / MmUnmapViewInSessionSpace.
2) KUSER_SHARED_DATA.ProcessorFeatures[39/40] coherence with baseline CPUID
   (XCR0=0x3: no AVX/AVX2 advertised by default).
3) Unexported ntoskrnl.exe!MmSetPageProtection via OnSysModExec sig-match.
"""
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
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )

BASE_RVA = 0x3000
KUSD_VA = 0xFFFFF78000000000


def _prolog(a: Asm64, stack_sz: int = 0xA0) -> None:
    for r in (RBX, RSI, RDI, R12, R13, R14):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0xA0) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R14, R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0006000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _pack_obj_attr_data(buf: bytearray, oa_off: int, us_off: int, str_off: int, nt_path: str) -> None:
    encoded = nt_path.encode("utf-16le")
    buf[str_off : str_off + len(encoded)] = encoded
    struct.pack_into("<HHI", buf, us_off, len(encoded), len(encoded) + 2, 0)
    struct.pack_into("<I", buf, oa_off, 0x30)
    struct.pack_into("<I", buf, oa_off + 0x18, 0x40)


class TestMmSectionAndFileInfo(KevlarTestBase):
    def test_file_object_query_and_sec_image_session_view(self) -> None:
        imports = [
            "IoCreateFileEx",
            "ObReferenceObjectByHandle",
            "ZwClose",
            "IoQueryFileInformation",
            "MmCreateSection",
            "MmMapViewInSessionSpace",
            "MmUnmapViewInSessionSpace",
            "ObfDereferenceObject",
        ]
        data = bytearray(0x400)
        oa_off, us_off, str_off = 0x00, 0x40, 0x60
        fh_off, iosb_off, fo_off, finfo_off, retlen_off = 0x100, 0x110, 0x130, 0x140, 0x180
        sec_off, base_off, view_sz_off = 0x190, 0x1A0, 0x1B0
        _pack_obj_attr_data(data, oa_off, us_off, str_off, r"\SystemRoot\System32\ntdll.dll")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # Wire UNICODE_STRING.Buffer & OBJECT_ATTRIBUTES.ObjectName
            a.lea_reg_rva(R10, BASE_RVA + us_off)
            a.lea_reg_rva(RAX, BASE_RVA + str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + oa_off)
            a.lea_reg_rva(RAX, BASE_RVA + us_off)
            a.emit(b"\x49\x89\x42\x10")

            # IoCreateFileEx(\SystemRoot\System32\ntdll.dll)
            a.lea_reg_rva(RCX, BASE_RVA + fh_off)
            a.mov_reg_imm64(RDX, 0x80100080)
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.lea_reg_rva(R9, BASE_RVA + iosb_off)
            a.xor_reg_reg(RAX)
            for off in (0x20, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70):
                a.mov_rsp_off_reg(off, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x60)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["IoCreateFileEx"])
            _fail_if_ne_imm32(a, 0, 1)

            # ObReferenceObjectByHandle(FileHandle, ..., NULL, 0, &FileObj, NULL)
            a.lea_reg_rva(R10, BASE_RVA + fh_off)
            a.emit(b"\x49\x8B\x0A")  # mov rcx, [r10] (FileHandle)
            a.mov_reg_imm64(RDX, 0x80100080)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + fo_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            _fail_if_ne_imm32(a, 0, 2)

            # Close file handle before querying FileObject & creating SEC_IMAGE section
            a.lea_reg_rva(R10, BASE_RVA + fh_off)
            a.emit(b"\x49\x8B\x0A")
            a.call_iat(iat["ZwClose"])
            _fail_if_ne_imm32(a, 0, 3)

            # Load FileObj into R12
            a.lea_reg_rva(R10, BASE_RVA + fo_off)
            a.emit(b"\x4D\x8B\x22")  # mov r12, [r10]
            a.mov_reg_reg(RAX, R12)
            a.fail_if_zero(4, "epilog")

            # Verify hydrated _FILE_OBJECT.Type == 5
            a.emit(b"\x41\x0F\xB7\x04\x24")  # movzx eax, word ptr [r12]
            _fail_if_ne_imm32(a, 5, 5)

            # IoQueryFileInformation(FileObj, FileStandardInformation=5, 24, &finfo, &retlen)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 5)
            a.mov_reg_imm64(R8, 24)
            a.lea_reg_rva(R9, BASE_RVA + finfo_off)
            a.lea_reg_rva(RAX, BASE_RVA + retlen_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["IoQueryFileInformation"])
            _fail_if_ne_imm32(a, 0, 6)

            # EndOfFile (+0x08) > 0x10000
            a.lea_reg_rva(R10, BASE_RVA + finfo_off)
            a.emit(b"\x49\x8B\x42\x08")
            a.mov_reg_imm64(RCX, 0x10000)
            a.emit(b"\x48\x39\xC8")
            a.jae("eof_ok")
            a.mov_reg_imm64(RAX, 0xC0006007)
            a.jmp_label("epilog")
            a.label("eof_ok")

            # MmCreateSection(&SecObj, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, NULL, FileObj)
            a.lea_reg_rva(RCX, BASE_RVA + sec_off)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x01000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, R12)
            a.call_iat(iat["MmCreateSection"])
            _fail_if_ne_imm32(a, 0, 8)

            # MmMapViewInSessionSpace(SecObj, &Base, &ViewSz)
            a.lea_reg_rva(R10, BASE_RVA + sec_off)
            a.emit(b"\x49\x8B\x0A")  # rcx = SecObj
            a.lea_reg_rva(RDX, BASE_RVA + base_off)
            a.lea_reg_rva(R8, BASE_RVA + view_sz_off)
            a.call_iat(iat["MmMapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 9)

            # Base >= 0xFFFF800000000000 (kernel/session space)
            a.lea_reg_rva(R10, BASE_RVA + base_off)
            a.emit(b"\x4D\x8B\x2A")  # r13 = Base
            a.mov_reg_imm64(RCX, 0xFFFF800000000000)
            a.emit(b"\x49\x39\xCD")
            a.jae("kva_ok")
            a.mov_reg_imm64(RAX, 0xC000600A)
            a.jmp_label("epilog")
            a.label("kva_ok")

            # ViewSz >= 0x10000
            a.lea_reg_rva(R10, BASE_RVA + view_sz_off)
            a.emit(b"\x49\x8B\x02")
            a.mov_reg_imm64(RCX, 0x10000)
            a.emit(b"\x48\x39\xC8")
            a.jae("vsz_ok")
            a.mov_reg_imm64(RAX, 0xC000600B)
            a.jmp_label("epilog")
            a.label("vsz_ok")

            # Check MZ (0x5A4D) and PE\0\0 (0x00004550)
            a.emit(b"\x41\x0F\xB7\x45\x00")  # movzx eax, word [r13]
            _fail_if_ne_imm32(a, 0x5A4D, 12)
            a.emit(b"\x41\x8B\x4D\x3C")      # mov ecx, dword [r13+0x3C]
            a.emit(b"\x41\x8B\x44\x0D\x00")  # mov eax, dword [r13+rcx]
            _fail_if_ne_imm32(a, 0x00004550, 13)

            # MmUnmapViewInSessionSpace(Base)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmUnmapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 14)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ObfDereferenceObject"])

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_kusd_processor_features_avx_match_baseline_cpuid(self) -> None:
        imports: list[str] = []

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            # KUSD.ProcessorFeatures[39] (AVX) == 0
            a.mov_reg_imm64(R12, KUSD_VA + 0x274)
            a.emit(b"\x41\x0F\xB6\x44\x24\x27")  # [39]
            _fail_if_ne_imm32(a, 0, 1)
            # KUSD.ProcessorFeatures[40] (AVX2) == 0
            a.emit(b"\x41\x0F\xB6\x44\x24\x28")  # [40]
            _fail_if_ne_imm32(a, 0, 2)

            # CPUID leaf 1 ECX bit 28 (AVX) == 0
            a.mov_reg_imm64(RAX, 1)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x89\xC8")
            a.emit(b"\xC1\xE8\x1C")
            a.emit(b"\x83\xE0\x01")
            _fail_if_ne_imm32(a, 0, 3)

            # CPUID leaf 7 subleaf 0 EBX bit 5 (AVX2) == 0
            a.mov_reg_imm64(RAX, 7)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x89\xD8")
            a.emit(b"\xC1\xE8\x05")
            a.emit(b"\x83\xE0\x01")
            _fail_if_ne_imm32(a, 0, 4)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_mm_create_section_sec_image_no_execute_on_execute_handle(self) -> None:
        imports = [
            "IoCreateFileEx",
            "MmCreateSection",
            "MmMapViewInSessionSpace",
            "MmUnmapViewInSessionSpace",
            "ZwClose",
        ]
        data = bytearray(0x300)
        oa_off, us_off, str_off = 0x00, 0x40, 0x60
        fh_off, iosb_off, sec_off, base_off, view_sz_off = 0x100, 0x110, 0x130, 0x140, 0x150
        _pack_obj_attr_data(data, oa_off, us_off, str_off, r"\SystemRoot\System32\ntdll.dll")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            a.lea_reg_rva(R10, BASE_RVA + us_off)
            a.lea_reg_rva(RAX, BASE_RVA + str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + oa_off)
            a.lea_reg_rva(RAX, BASE_RVA + us_off)
            a.emit(b"\x49\x89\x42\x10")

            # IoCreateFileEx with FILE_EXECUTE | SYNCHRONIZE (0x00100020) - NO FILE_READ_DATA
            a.lea_reg_rva(RCX, BASE_RVA + fh_off)
            a.mov_reg_imm64(RDX, 0x00100020)
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.lea_reg_rva(R9, BASE_RVA + iosb_off)
            a.xor_reg_reg(RAX)
            for off in (0x20, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70):
                a.mov_rsp_off_reg(off, RAX)
            a.mov_reg_imm64(RAX, 0x80)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 7)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x38, RAX)
            a.mov_reg_imm64(RAX, 0x60)
            a.mov_rsp_off_reg(0x40, RAX)
            a.call_iat(iat["IoCreateFileEx"])
            _fail_if_ne_imm32(a, 0, 1)

            # MmCreateSection(..., PAGE_EXECUTE_READ, SEC_IMAGE_NO_EXECUTE=0x11000000, FileHandle, NULL)
            a.lea_reg_rva(R10, BASE_RVA + fh_off)
            a.emit(b"\x4D\x8B\x22")  # r12 = FileHandle
            a.lea_reg_rva(RCX, BASE_RVA + sec_off)
            a.mov_reg_imm64(RDX, 0x000F001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x11000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R12)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["MmCreateSection"])
            _fail_if_ne_imm32(a, 0, 2)

            # MmMapViewInSessionSpace(SecObj, &Base, &ViewSz)
            a.lea_reg_rva(R10, BASE_RVA + sec_off)
            a.emit(b"\x49\x8B\x0A")
            a.lea_reg_rva(RDX, BASE_RVA + base_off)
            a.lea_reg_rva(R8, BASE_RVA + view_sz_off)
            a.call_iat(iat["MmMapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 3)

            a.lea_reg_rva(R10, BASE_RVA + base_off)
            a.emit(b"\x4D\x8B\x2A")  # r13 = Base
            a.mov_reg_imm64(RCX, 0xFFFF800000000000)
            a.emit(b"\x49\x39\xCD")
            a.jae("kva_ok")
            a.mov_reg_imm64(RAX, 0xC0006004)
            a.jmp_label("epilog")
            a.label("kva_ok")

            a.lea_reg_rva(R10, BASE_RVA + view_sz_off)
            a.emit(b"\x49\x8B\x02")
            a.mov_reg_imm64(RCX, 0x10000)
            a.emit(b"\x48\x39\xC8")
            a.jae("vsz_ok")
            a.mov_reg_imm64(RAX, 0xC0006005)
            a.jmp_label("epilog")
            a.label("vsz_ok")

            a.emit(b"\x41\x0F\xB7\x45\x00")
            _fail_if_ne_imm32(a, 0x5A4D, 6)
            a.emit(b"\x41\x8B\x4D\x3C")
            a.emit(b"\x41\x8B\x44\x0D\x00")
            _fail_if_ne_imm32(a, 0x00004550, 7)

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmUnmapViewInSessionSpace"])
            _fail_if_ne_imm32(a, 0, 8)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])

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
