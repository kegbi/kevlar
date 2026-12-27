#!/usr/bin/env python3
"""Integration tests for RootDirectory, PE64 SEC_IMAGE, MemoryMappedFilenameInformation, ProcVmMap, and ZwDuplicateObject."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import R8, R9, RAX, RBX, RCX, RDX, Asm64, KevlarTestBase, build_synthetic_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import R8, R9, RAX, RBX, RCX, RDX, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw)


def _emit_init_us(a: Asm64, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)


def _emit_init_oa(a: Asm64, oa_rva: int, us_rva: int, wstr_rva: int, byte_len: int, root_imm: int = 0) -> None:
    _emit_init_us(a, us_rva, wstr_rva, byte_len)
    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    a.mov_reg_imm64(RAX, root_imm)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, 0x40)
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


def _emit_fail_if_ne_eax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_eq_{fail_code:x}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _make_minimal_pe64_bytes() -> bytes:
    """Minimal valid PE64 file with .text (RX @ 0x1000) and .rdata (R @ 0x2000)."""
    pe = bytearray(0x600)
    struct.pack_into("<H", pe, 0x00, 0x5A4D)
    struct.pack_into("<I", pe, 0x3C, 0x80)
    struct.pack_into("<I", pe, 0x80, 0x00004550)
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x98 + 0, 0x020B)
    struct.pack_into("<Q", pe, 0x98 + 24, 0x140000000)
    struct.pack_into("<I", pe, 0x98 + 32, 0x1000)
    struct.pack_into("<I", pe, 0x98 + 36, 0x200)
    struct.pack_into("<I", pe, 0x98 + 56, 0x3000)
    struct.pack_into("<I", pe, 0x98 + 60, 0x200)
    struct.pack_into("<I", pe, 0x98 + 108, 16)
    struct.pack_into("<8sIIIIIIHHI", pe, 0x188, b".text\x00\x00\x00", 0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", pe, 0x1B0, b".rdata\x00\x00", 0x100, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    pe[0x200:0x204] = b"\xB8\x42\x00\x00"
    pe[0x400:0x404] = b"RDAT"
    return bytes(pe)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarWdmSectionsAndBitmap(KevlarTestBase):
    def test_root_directory_and_sec_image_and_procvm(self) -> None:
        imports = [
            "NtOpenDirectoryObject",
            "ZwCreateEvent",
            "ZwCreateKey",
            "ZwCreateFile",
            "ZwWriteFile",
            "ZwCreateSection",
            "ZwMapViewOfSection",
            "ZwUnmapViewOfSection",
            "ZwQueryVirtualMemory",
            "ZwAllocateVirtualMemory",
            "ZwProtectVirtualMemory",
            "ZwFreeVirtualMemory",
            "ZwDuplicateObject",
            "ZwClose",
        ]
        pe_bytes = _make_minimal_pe64_bytes()
        bad_bytes = b"NOT_A_VALID_PE64_FILE_DATA_01234"
        data = bytearray(0x1000)
        l_dir = _put_wstr(data, 0x000, "\\BaseNamedObjects")
        l_evrel = _put_wstr(data, 0x040, "RootedEv")
        l_badrel = _put_wstr(data, 0x070, "\\LeadingSlash")
        l_rkey = _put_wstr(data, 0x0A0, "\\Registry\\Machine\\SOFTWARE\\KevlarRootTest")
        l_sub = _put_wstr(data, 0x110, "ChildKey")
        l_good = _put_wstr(data, 0x140, "\\??\\C:\\kevlar_secimg.sys")
        l_badf = _put_wstr(data, 0x190, "\\??\\C:\\kevlar_badpe.sys")
        data[0x200 : 0x200 + len(pe_bytes)] = pe_bytes
        data[0x800 : 0x800 + len(bad_bytes)] = bad_bytes
        # Scratch layout: 0x900..0xFFF (all in .data page RVA 0x3900..0x3FFF)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x70)

            # 1) RootDirectory: valid dir + relative name succeeds
            _emit_init_oa(a, 0x3900, 0x3940, 0x3000, l_dir)
            a.lea_reg_rva(RCX, 0x3960)
            a.mov_reg_imm64(RDX, 0x0003)
            a.lea_reg_rva(R8, 0x3900)
            a.call_iat(iat["NtOpenDirectoryObject"])
            a.fail_if_nonzero_eax(1, "epilog")

            _emit_init_oa(a, 0x3900, 0x3940, 0x3040, l_evrel)
            a.mov_rax_rva64(0x3960)
            a.mov_rva64_rax(0x3908)
            a.lea_reg_rva(RCX, 0x3968)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3900)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["ZwCreateEvent"])
            a.fail_if_nonzero_eax(2, "epilog")

            # Unknown non-null RootDirectory -> 0xC0000008
            _emit_init_oa(a, 0x3900, 0x3940, 0x3040, l_evrel, root_imm=0xDEADBEEF)
            a.lea_reg_rva(RCX, 0x3970)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3900)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["ZwCreateEvent"])
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000E01, "epilog")

            # Leading '\' with valid RootDirectory -> 0xC000003B
            _emit_init_oa(a, 0x3900, 0x3940, 0x3070, l_badrel)
            a.mov_rax_rva64(0x3960)
            a.mov_rva64_rax(0x3908)
            a.lea_reg_rva(RCX, 0x3970)
            a.mov_reg_imm64(RDX, 0x1F0003)
            a.lea_reg_rva(R8, 0x3900)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["ZwCreateEvent"])
            _emit_fail_if_ne_eax(a, 0xC000003B, 0xC0000E02, "epilog")

            # VReg RootDirectory child create succeeds
            _emit_init_oa(a, 0x3900, 0x3940, 0x30A0, l_rkey)
            a.lea_reg_rva(RCX, 0x3978)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3900)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(3, "epilog")

            _emit_init_oa(a, 0x3900, 0x3940, 0x3110, l_sub)
            a.mov_rax_rva64(0x3978)
            a.mov_rva64_rax(0x3908)
            a.lea_reg_rva(RCX, 0x3980)
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3900)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.fail_if_nonzero_eax(4, "epilog")

            def emit_write_vfs(path_rva: int, path_len: int, buf_rva: int, buf_len: int, h_rva: int, step: int) -> None:
                _emit_init_oa(a, 0x3900, 0x3940, path_rva, path_len)
                a.lea_reg_rva(RCX, h_rva)
                a.mov_reg_imm64(RDX, 0xC0100080)
                a.lea_reg_rva(R8, 0x3900)
                a.lea_reg_rva(R9, 0x3990)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, 0x80)
                a.mov_rsp_off_reg(0x28, RAX)
                a.mov_reg_imm64(RAX, 7)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, 5)
                a.mov_rsp_off_reg(0x38, RAX)
                a.mov_reg_imm64(RAX, 0x20)
                a.mov_rsp_off_reg(0x40, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x48, RAX)
                a.mov_rsp_off_reg(0x50, RAX)
                a.call_iat(iat["ZwCreateFile"])
                a.fail_if_nonzero_eax(step, "epilog")

                a.mov_rax_rva64(h_rva)
                a.mov_reg_reg(RCX, RAX)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(RAX, 0x3990)
                a.mov_rsp_off_reg(0x20, RAX)
                a.lea_reg_rva(RAX, buf_rva)
                a.mov_rsp_off_reg(0x28, RAX)
                a.mov_reg_imm64(RAX, buf_len)
                a.mov_rsp_off_reg(0x30, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x38, RAX)
                a.mov_rsp_off_reg(0x40, RAX)
                a.call_iat(iat["ZwWriteFile"])
                a.fail_if_nonzero_eax(step + 1, "epilog")

            emit_write_vfs(0x3190, l_badf, 0x3800, len(bad_bytes), 0x39A0, 10)
            emit_write_vfs(0x3140, l_good, 0x3200, len(pe_bytes), 0x39A8, 12)

            # Malformed PE with SEC_IMAGE -> STATUS_INVALID_IMAGE_FORMAT (0xC000007B)
            a.lea_reg_rva(RCX, 0x39B0)
            a.mov_reg_imm64(RDX, 0xF001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x01000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rax_rva64(0x39A0)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateSection"])
            _emit_fail_if_ne_eax(a, 0xC000007B, 0xC0000E03, "epilog")

            # Valid PE64 with SEC_IMAGE -> SUCCESS; close file handle before mapping
            a.lea_reg_rva(RCX, 0x39B8)
            a.mov_reg_imm64(RDX, 0xF001F)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0x20)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x01000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rax_rva64(0x39A8)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateSection"])
            a.fail_if_nonzero_eax(14, "epilog")

            a.mov_rax_rva64(0x39A8)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            def emit_map(sec_rva: int, base_rva: int, sz_rva: int, init_sz: int, prot: int, step: int) -> None:
                a.xor_reg_reg(RAX)
                a.mov_rva64_rax(base_rva)
                a.mov_reg_imm64(RAX, init_sz)
                a.mov_rva64_rax(sz_rva)
                a.mov_rax_rva64(sec_rva)
                a.mov_reg_reg(RCX, RAX)
                a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
                a.lea_reg_rva(R8, base_rva)
                a.xor_reg_reg(R9)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_rsp_off_reg(0x28, RAX)
                a.lea_reg_rva(RAX, sz_rva)
                a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, 1)
                a.mov_rsp_off_reg(0x38, RAX)
                a.xor_reg_reg(RAX)
                a.mov_rsp_off_reg(0x40, RAX)
                a.mov_reg_imm64(RAX, prot)
                a.mov_rsp_off_reg(0x48, RAX)
                a.call_iat(iat["ZwMapViewOfSection"])
                if step >= 0:
                    a.fail_if_nonzero_eax(step, "epilog")

            emit_map(0x39B8, 0x39C0, 0x39C8, 0, 0x20, 15)

            # Verify MZ & .text bytes
            a.mov_rax_rva64(0x39C0)
            a.emit(b"\x0F\xB7\x00")
            _emit_fail_if_ne_eax(a, 0x5A4D, 0xC0000E04, "epilog")
            a.mov_rax_rva64(0x39C0)
            a.emit(b"\x8B\x80\x00\x10\x00\x00")
            _emit_fail_if_ne_eax(a, 0x000042B8, 0xC0000E05, "epilog")

            # QueryVirtualMemory(class=0) -> MEM_IMAGE (0x01000000)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x39C0)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3A00)
            a.mov_reg_imm64(RAX, 48)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3A40)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryVirtualMemory"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.lea_reg_rva(RBX, 0x3A00)
            a.emit(b"\x8B\x43\x28")
            _emit_fail_if_ne_eax(a, 0x01000000, 0xC0000E06, "epilog")

            # QueryVirtualMemory(class=2 MemoryMappedFilenameInformation)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x39C0)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 2)
            a.lea_reg_rva(R9, 0x3A50)
            a.mov_reg_imm64(RAX, 0x200)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3A40)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryVirtualMemory"])
            a.fail_if_nonzero_eax(17, "epilog")
            a.lea_reg_rva(RBX, 0x3A50)
            a.emit(b"\x0F\xB7\x03")
            a.fail_if_zero(18, "epilog")

            # 3) ProcVmMap: invalid AllocationType, unalloc free, split protect
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3C60)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rva64_rax(0x3C68)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3C60)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3C68)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            _emit_fail_if_ne_eax(a, 0xC000000D, 0xC0000E07, "epilog")

            a.mov_reg_imm64(RAX, 0x50000000)
            a.mov_rva64_rax(0x3C70)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3C78)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3C70)
            a.lea_reg_rva(R8, 0x3C78)
            a.mov_reg_imm64(R9, 0x8000)
            a.call_iat(iat["ZwFreeVirtualMemory"])
            _emit_fail_if_ne_eax(a, 0xC00000A0, 0xC0000E08, "epilog")

            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3C60)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rva64_rax(0x3C68)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3C60)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3C68)
            a.mov_reg_imm64(RAX, 0x3000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(19, "epilog")

            a.mov_rax_rva64(0x3C60)
            a.emit(b"\x48\x05\x00\x10\x00\x00")
            a.mov_rva64_rax(0x3C80)
            a.mov_reg_imm64(RAX, 0x1000)
            a.mov_rva64_rax(0x3C88)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(RDX, 0x3C80)
            a.lea_reg_rva(R8, 0x3C88)
            a.mov_reg_imm64(R9, 0x02)
            a.lea_reg_rva(RAX, 0x3C90)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwProtectVirtualMemory"])
            a.fail_if_nonzero_eax(20, "epilog")

            # Verify page 0 RW (4) and page 1 RO (2)
            for addr_rva, exp_prot, fail_c, st in ((0x3C60, 0x04, 0xC0000E09, 21), (0x3C80, 0x02, 0xC0000E0A, 22)):
                a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
                a.mov_rax_rva64(addr_rva)
                a.mov_reg_reg(RDX, RAX)
                a.xor_reg_reg(R8)
                a.lea_reg_rva(R9, 0x3A00)
                a.mov_reg_imm64(RAX, 48)
                a.mov_rsp_off_reg(0x20, RAX)
                a.lea_reg_rva(RAX, 0x3A40)
                a.mov_rsp_off_reg(0x28, RAX)
                a.call_iat(iat["ZwQueryVirtualMemory"])
                a.fail_if_nonzero_eax(st, "epilog")
                a.lea_reg_rva(RBX, 0x3A00)
                a.emit(b"\x8B\x43\x24")
                _emit_fail_if_ne_eax(a, exp_prot, fail_c, "epilog")

            # 4) ZwDuplicateObject shares backing & honors DUPLICATE_CLOSE_SOURCE (0x1)
            a.mov_reg_imm64(RAX, 0x2000)
            a.mov_rva64_rax(0x3CA0)
            a.lea_reg_rva(RCX, 0x3CA8)
            a.mov_reg_imm64(RDX, 0xF001F)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3CA0)
            a.mov_reg_imm64(RAX, 0x04)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x08000000)
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateSection"])
            a.fail_if_nonzero_eax(23, "epilog")

            emit_map(0x3CA8, 0x3CB0, 0x3CB8, 0x1000, 0x04, 24)
            a.mov_rax_rva64(0x3CB0)
            a.mov_reg_imm64(RCX, 0xCAFEBABE11223344)
            a.emit(b"\x48\x89\x08")

            # Data section reports MEM_MAPPED (0x40000)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3CB0)
            a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3A00)
            a.mov_reg_imm64(RAX, 48)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3A40)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwQueryVirtualMemory"])
            a.fail_if_nonzero_eax(25, "epilog")
            a.lea_reg_rva(RBX, 0x3A00)
            a.emit(b"\x8B\x43\x28")
            _emit_fail_if_ne_eax(a, 0x40000, 0xC0000E0B, "epilog")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3CA8)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R9, 0x3CC0)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 0x01)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwDuplicateObject"])
            a.fail_if_nonzero_eax(26, "epilog")

            # Old closed source fails with 0xC0000008
            emit_map(0x3CA8, 0x3CC8, 0x3CD0, 0x1000, 0x04, -1)
            _emit_fail_if_ne_eax(a, 0xC0000008, 0xC0000E0C, "epilog")

            # Duplicated handle shares backing and sees marker
            emit_map(0x3CC0, 0x3CC8, 0x3CD0, 0x1000, 0x04, 27)
            a.mov_rax_rva64(0x3CC8)
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xCAFEBABE11223344)
            a.cmp_rax_reg(RCX)
            a.jz("dup_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0D)
            a.jmp_label("epilog")
            a.label("dup_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x70)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as tmp:
            sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, driver_name="test_root_secimg.sys")
            self.assertEqual(int(summary.get("driver_entry_status", "1"), 16), 0, f"{summary}\n{cp.stdout}\n{cp.stderr}")


if __name__ == "__main__":
    unittest.main()
