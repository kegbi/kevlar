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
            # Load KUSD.ProcessorFeatures[39] (AVX) into R13 and [40] (AVX2) into R14
            a.mov_reg_imm64(R12, KUSD_VA + 0x274)
            a.emit(b"\x45\x0F\xB6\x6C\x24\x27")  # movzx r13d, byte ptr [r12+39]
            a.emit(b"\x45\x0F\xB6\x74\x24\x28")  # movzx r14d, byte ptr [r12+40]

            # CPUID leaf 1 ECX bit 28 (AVX) must equal KUSD.ProcessorFeatures[39]
            a.mov_reg_imm64(RAX, 1)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x89\xC8")
            a.emit(b"\xC1\xE8\x1C")
            a.emit(b"\x83\xE0\x01")
            a.emit(b"\x44\x39\xE8")  # cmp eax, r13d
            a.jz("avx_coherent")
            a.mov_reg_imm64(RAX, 0xC0006001)
            a.jmp_label("epilog")
            a.label("avx_coherent")

            # CPUID leaf 7 subleaf 0 EBX bit 5 (AVX2) must equal KUSD.ProcessorFeatures[40]
            a.mov_reg_imm64(RAX, 7)
            a.xor_reg_reg(RCX)
            a.emit(b"\x0F\xA2")
            a.emit(b"\x89\xD8")
            a.emit(b"\xC1\xE8\x05")
            a.emit(b"\x83\xE0\x01")
            a.emit(b"\x44\x39\xF0")  # cmp eax, r14d
            a.jz("avx2_coherent")
            a.mov_reg_imm64(RAX, 0xC0006002)
            a.jmp_label("epilog")
            a.label("avx2_coherent")

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        for label, extra in (("auto", []), ("unicorn", ["--backend", "unicorn"])):
            with tempfile.TemporaryDirectory() as tmp:
                _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=extra)
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, f"{label}: {json.dumps(summary, indent=2)}")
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


    def test_qsort_large_array_reuses_single_callback_engine(self) -> None:
        imports = ["ExAllocatePoolWithTag", "ExFreePoolWithTag", "qsort", "bsearch"]
        data = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            # Allocate 512 * 4 = 0x800 bytes
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x800)
            a.mov_reg_imm64(R8, 0x74725351)  # 'QSrt'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            # Fill descending: arr[i] = 512 - i
            a.xor_reg_reg(RCX)
            a.label("fill_loop")
            a.mov_reg_imm64(RDX, 512)
            a.emit(b"\x29\xCA")              # sub edx, ecx (512 - i)
            a.emit(b"\x41\x89\x14\x8C")      # mov [r12 + rcx*4], edx
            a.emit(b"\xFF\xC1")              # inc ecx
            a.emit(b"\x81\xF9\x00\x02\x00\x00")  # cmp ecx, 512
            a.jnz("fill_loop")

            # qsort(arr, 512, 4, cmp_u32)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 512)
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_label(R9, "cmp_u32")
            a.call_iat(iat["qsort"])

            # Verify arr[i] == i + 1 for all 512 entries
            a.xor_reg_reg(RCX)
            a.label("check_loop")
            a.emit(b"\x41\x8B\x04\x8C")      # mov eax, [r12 + rcx*4]
            a.emit(b"\x8D\x51\x01")          # lea edx, [rcx + 1]
            a.emit(b"\x39\xD0")              # cmp eax, edx
            a.jz("elem_ok")
            a.mov_reg_imm64(RAX, 0xC0006002)
            a.jmp_label("free_buf")
            a.label("elem_ok")
            a.emit(b"\xFF\xC1")
            a.emit(b"\x81\xF9\x00\x02\x00\x00")
            a.jnz("check_loop")

            # bsearch(&key=377, arr, 512, 4, cmp_u32) -> &arr[376]
            a.mov_reg_imm64(RAX, 377)
            a.emit(b"\x89\x44\x24\x40")      # [rsp+0x40] = 377
            a.emit(b"\x48\x8D\x4C\x24\x40")  # rcx = &key
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 512)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_label(RAX, "cmp_u32")
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["bsearch"])
            a.emit(b"\x49\x8D\x8C\x24\xE0\x05\x00\x00")  # rcx = r12 + 376*4 (0x5E0)
            a.cmp_rax_reg(RCX)
            a.jz("bs_ok")
            a.mov_reg_imm64(RAX, 0xC0006003)
            a.jmp_label("free_buf")
            a.label("bs_ok")

            a.xor_reg_reg(R13)
            a.jmp_label("do_free")
            a.label("free_buf")
            a.mov_reg_reg(R13, RAX)
            a.label("do_free")
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x74725351)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.mov_reg_reg(RAX, R13)
            _epilog(a)

            # cmp_u32(const uint32_t* a, const uint32_t* b)
            a.label("cmp_u32")
            a.emit(b"\x8B\x01")          # mov eax, [rcx]
            a.emit(b"\x8B\x0A")          # mov ecx, [rdx]
            a.emit(b"\x39\xC8")          # cmp eax, ecx
            a.jz("cmp_eq")
            a.jae("cmp_gt")
            a.emit(b"\xB8\xFF\xFF\xFF\xFF")  # -1
            a.ret()
            a.label("cmp_gt")
            a.emit(b"\xB8\x01\x00\x00\x00")  # +1
            a.ret()
            a.label("cmp_eq")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            callstack_hits = log_text.count("Track existing 'CallStack'")
            self.assertLessEqual(callstack_hits, 3, f"expected <=3 callback engines, got {callstack_hits}")

    def test_mm_set_page_protection_real_ntoskrnl_sig_match(self) -> None:
        nt_path = Path(r"C:\Windows\System32\ntoskrnl.exe")
        if not nt_path.is_file():
            self.skipTest("ntoskrnl.exe not present")
        raw = nt_path.read_bytes()
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        num_sec = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
        opt_sz = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_sz
        sections = []
        for i in range(num_sec):
            o = sec_off + i * 40
            vsz, va, rsz, rptr, chars = struct.unpack_from("<IIII12xI", raw, o + 8)
            if chars & 0x20000000:
                sections.append((va, rptr, min(rsz, vsz if vsz else rsz)))

        def rva_bytes(rva: int, length: int) -> bytes:
            for va, rptr, sz in sections:
                if va <= rva and (rva - va) + length <= sz:
                    p = rptr + (rva - va)
                    return raw[p : p + length]
            return b""

        alloc_rva = free_rva = setprot_rva = None
        head_a = bytes.fromhex("48 83 ec 28 45 33 c9 45 33 c0 e8")
        tail_a = bytes.fromhex("48 83 c4 28 c3")
        test_rcx = bytes.fromhex("48 f7 c1 ff 0f 00 00")
        head_f = bytes.fromhex("48 89 5c 24 20 55 56 57 41 54 41 55 41 56 41 57 48 8b ec 48 83 ec 60")
        test_rdx = bytes.fromhex("48 f7 c2 ff 0f 00 00")
        pte_mask = bytes.fromhex("48 b8 f8 ff ff ff 7f 00 00 00")
        head_p = bytes.fromhex("48 89 5c 24 08 48 89 74 24 10 57 48 83 ec 20 41 8b f8 48 8b f2 48 8b d9 e8")
        mid_p = bytes.fromhex("85 c0 75 39 8b cf e8")
        chk_p = bytes.fromhex("83 f8 07 77 2d 8b d0 83 e2 05 80 fa 05 74 23 a8 02")

        for va, rptr, sz in sections:
            chunk = raw[rptr : rptr + sz]
            if alloc_rva is None:
                pos = 0
                while True:
                    pos = chunk.find(head_a, pos)
                    if pos == -1 or pos + 20 > len(chunk):
                        break
                    if chunk[pos + 15 : pos + 20] == tail_a:
                        rel = struct.unpack_from("<i", chunk, pos + 11)[0]
                        if test_rcx in rva_bytes(va + pos + 15 + rel, 64):
                            alloc_rva = va + pos
                            break
                    pos += 1
            if free_rva is None:
                pos = 0
                while True:
                    pos = chunk.find(head_f, pos)
                    if pos == -1 or pos + 0x50 > len(chunk):
                        break
                    w = chunk[pos : pos + 0x50]
                    if test_rdx in w and pte_mask in w:
                        free_rva = va + pos
                        break
                    pos += 1
            if setprot_rva is None:
                pos = 0
                while True:
                    pos = chunk.find(head_p, pos)
                    if pos == -1 or pos + 0x40 > len(chunk):
                        break
                    if chunk[pos + 0x1D : pos + 0x24] == mid_p and chunk[pos + 0x28 : pos + 0x39] == chk_p:
                        setprot_rva = va + pos
                        break
                    pos += 1

        if alloc_rva is None or free_rva is None or setprot_rva is None:
            self.skipTest("host ntoskrnl.exe build does not match independent-page/MmSetPageProtection sigs")

        imports = ["ZwQuerySystemInformation", "ExAllocatePoolWithTag", "ExFreePoolWithTag"]
        data = bytearray(0x40)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x20000)
            a.mov_reg_imm64(R8, 0x70534D4D)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_imm64(RCX, 11)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 0x20000)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ZwQuerySystemInformation"])
            _fail_if_ne_imm32(a, 0, 2)
            a.emit(b"\x49\x8B\x5C\x24\x18")  # rbx = ntoskrnl ImageBase

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x70534D4D)
            a.call_iat(iat["ExFreePoolWithTag"])

            a.mov_reg_imm64(RCX, 0x2000)
            a.mov_reg_imm64(RDX, 0xFFFFFFFF)
            a.mov_reg_imm64(RAX, alloc_rva)
            a.emit(b"\x48\x01\xD8")
            a.emit(b"\xFF\xD0")
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 2)  # PAGE_READONLY
            a.mov_reg_imm64(RAX, setprot_rva)
            a.emit(b"\x48\x01\xD8")
            a.emit(b"\xFF\xD0")
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 1, 4)

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 4)  # PAGE_READWRITE
            a.mov_reg_imm64(RAX, setprot_rva)
            a.emit(b"\x48\x01\xD8")
            a.emit(b"\xFF\xD0")
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 1, 5)

            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.emit(b"\x49\x89\x0C\x24")
            a.emit(b"\x49\x8B\x04\x24")
            a.cmp_rax_reg(RCX)
            a.jz("rw_ok")
            a.mov_reg_imm64(RAX, 0xC0006006)
            a.jmp_label("epilog")
            a.label("rw_ok")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(RAX, free_rva)
            a.emit(b"\x48\x01\xD8")
            a.emit(b"\xFF\xD0")

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, summary = self.run_kevlar(tmp_path, sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            api_names = {a["name"] for a in summary["resolved_apis"]}
            self.assertNotIn("MmMapIoSpaceEx", api_names)
            self.assertIn("MmSetPageProtection", api_names)
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertIn("SysMod sig-match: ntoskrnl.exe!MmSetPageProtection", log_text)

    def _build_shutdown_cm_driver(self, spin_in_cm_cb: bool) -> bytes:
        imports = [
            "IoCreateDevice",
            "IoRegisterShutdownNotification",
            "CmRegisterCallbackEx",
            "ZwOpenKey",
            "ZwClose",
            "IofCompleteRequest",
            "IoDeleteDevice",
            "CmUnRegisterCallback",
        ]
        dev_name = r"\Device\KevlarShutCmTest"
        alt_str = "13371"
        reg_path = r"\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion"
        data = bytearray(0x400)
        dev_us_off, dev_str_off = 0x00, 0x20
        alt_us_off, alt_str_off = 0x80, 0xA0
        oa_off, reg_us_off, reg_str_off = 0x100, 0x140, 0x160
        dev_ptr_off, cookie_off, kh_off = 0x280, 0x288, 0x290
        cb_hits_off = 0x298
        _pack_obj_attr_data(data, oa_off, reg_us_off, reg_str_off, reg_path)
        dev_b = dev_name.encode("utf-16le")
        data[dev_str_off : dev_str_off + len(dev_b)] = dev_b
        struct.pack_into("<HH", data, dev_us_off, len(dev_b), len(dev_b) + 2)
        alt_b = alt_str.encode("utf-16le")
        data[alt_str_off : alt_str_off + len(alt_b)] = alt_b
        struct.pack_into("<HH", data, alt_us_off, len(alt_b), len(alt_b) + 2)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # DriverUnload (+0x68) & MajorFunction[IRP_MJ_SHUTDOWN=16] (+0xF0)
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x49\x89\x44\x24\x68")
            a.lea_reg_label(RAX, "dispatch_shutdown")
            a.emit(b"\x49\x89\x84\x24\xF0\x00\x00\x00")

            # Wire UNICODE_STRING buffers and OBJECT_ATTRIBUTES.ObjectName
            a.lea_reg_rva(R10, BASE_RVA + dev_us_off)
            a.lea_reg_rva(RAX, BASE_RVA + dev_str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + alt_us_off)
            a.lea_reg_rva(RAX, BASE_RVA + alt_str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + reg_us_off)
            a.lea_reg_rva(RAX, BASE_RVA + reg_str_off)
            a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_rva(R10, BASE_RVA + oa_off)
            a.lea_reg_rva(RAX, BASE_RVA + reg_us_off)
            a.emit(b"\x49\x89\x42\x10")

            # IoCreateDevice(DrvObj, 0, &dev_us, 0x22, 0, 0, &dev_ptr)
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, BASE_RVA + dev_us_off)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, BASE_RVA + dev_ptr_off)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            _fail_if_ne_imm32(a, 0, 1)

            # IoRegisterShutdownNotification(dev_ptr)
            a.mov_rax_rva64(BASE_RVA + dev_ptr_off)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoRegisterShutdownNotification"])
            _fail_if_ne_imm32(a, 0, 2)

            # CmRegisterCallbackEx(cm_cb, &alt_us, DrvObj, NULL, &cookie, NULL)
            a.lea_reg_label(RCX, "cm_cb")
            a.lea_reg_rva(RDX, BASE_RVA + alt_us_off)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, BASE_RVA + cookie_off)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            _fail_if_ne_imm32(a, 0, 3)

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x60)

            # CmRegisterCallbackEx callback: increment counter; optionally spin
            a.label("cm_cb")
            a.lea_reg_rva(R10, BASE_RVA + cb_hits_off)
            a.emit(b"\x49\xFF\x02")  # inc qword ptr [r10]
            if spin_in_cm_cb:
                a.label("cm_spin")
                a.emit(b"\xF3\x90")  # pause
                a.jmp_label("cm_spin")
            a.xor_reg_reg(RAX)
            a.ret()

            # IRP_MJ_SHUTDOWN: ZwOpenKey (triggers nested CmCallback), ZwClose, IofCompleteRequest
            a.label("dispatch_shutdown")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RDX)  # IRP
            a.lea_reg_rva(RCX, BASE_RVA + kh_off)
            a.mov_reg_imm64(RDX, 0x20019)  # KEY_READ
            a.lea_reg_rva(R8, BASE_RVA + oa_off)
            a.call_iat(iat["ZwOpenKey"])
            a.emit(b"\x85\xC0")
            a.jcc_label(0x88, "shut_no_close")  # js
            a.mov_rax_rva64(BASE_RVA + kh_off)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.label("shut_no_close")
            a.emit(b"\x41\xC7\x44\x24\x30\x00\x00\x00\x00")  # Irp->IoStatus.Status = 0
            a.emit(b"\x49\xC7\x44\x24\x38\x00\x00\x00\x00")  # Irp->IoStatus.Information = 0
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()

            # DriverUnload: CmUnRegisterCallback + IoDeleteDevice
            a.label("driver_unload")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(BASE_RVA + cookie_off)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.mov_rax_rva64(BASE_RVA + dev_ptr_off)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        return build_synthetic_sys(imports, build_code, data_blob=bytes(data))

    def test_shutdown_irp_with_cm_callback_completes_and_timeout_is_uaf_safe(self) -> None:
        # Sub-case A: normal completion of IRP_MJ_SHUTDOWN invoking ZwOpenKey + CmRegisterCallbackEx + unload.
        sys_ok = self._build_shutdown_cm_driver(spin_in_cm_cb=False)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            replay_json = tmp_path / "replay_ok.json"
            replay_json.write_text(
                json.dumps({"ops": [{"op": "shutdown"}, {"op": "unload"}]}),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(tmp_path, sys_ok, extra_args=["--replay-ioctl", str(replay_json)])
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            self.assertTrue(summary.get("driver_unload_executed"), json.dumps(summary, indent=2))
            ops = {o["op"]: o for o in summary.get("ioctl_replay_results", [])}
            self.assertIn("shutdown", ops)
            self.assertEqual(int(ops["shutdown"]["status"], 16), 0)
            self.assertGreaterEqual(int(ops["shutdown"]["information"]), 1)
            self.assertIn("unload", ops)
            self.assertEqual(int(ops["unload"]["status"], 16), 0)
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("HOOK CRASH", log_text)
            self.assertNotIn("0xc0000005", log_text.lower())

        # Sub-case B: forced IRP_MJ_SHUTDOWN timeout while worker is inside nested CmRegisterCallbackEx GuestCallbackSession.
        sys_spin = self._build_shutdown_cm_driver(spin_in_cm_cb=True)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            replay_json = tmp_path / "replay_timeout.json"
            replay_json.write_text(
                json.dumps({"ops": [{"op": "shutdown", "timeout_ms": 200}]}),
                encoding="utf-8",
            )
            cp, summary = self.run_kevlar(tmp_path, sys_spin, extra_args=["--replay-ioctl", str(replay_json)])
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            ops = {o["op"]: o for o in summary.get("ioctl_replay_results", [])}
            self.assertIn("shutdown", ops)
            log_text = (tmp_path / "out" / "kevlar.log").read_text(encoding="utf-8", errors="replace")
            self.assertNotIn("HOOK CRASH", log_text)
            self.assertNotIn("SYSMOD HOOK CRASH", log_text)
            self.assertNotIn("0xc0000005", log_text.lower())


if __name__ == "__main__":
    unittest.main()
