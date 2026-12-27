#!/usr/bin/env python3
"""Integration tests for extended NDIS exports and NMR attach/detach lifecycle."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12, R13, R14, R15, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]

DATA_RVA = 0x6000
DATA_SIZE = 0x4000


def _prolog(a: Asm64, stack: int = 0x60) -> None:
    a.push_reg(RBX)
    a.push_reg(R12)
    a.push_reg(R13)
    a.push_reg(R14)
    a.push_reg(R15)
    a.sub_rsp(stack)


def _epilog(a: Asm64, stack: int = 0x60) -> None:
    a.add_rsp(stack)
    a.pop_reg(R15)
    a.pop_reg(R14)
    a.pop_reg(R13)
    a.pop_reg(R12)
    a.pop_reg(RBX)
    a.ret()


def _expect_eax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_eax_{code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _expect_rax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_rax_{code}_{len(a.buf)}"
    a.mov_reg_imm64(R11, expected)
    a.cmp_rax_reg(R11)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _expect_nonzero_rax(a: Asm64, code: int, epilog: str) -> None:
    ok = f"_ok_nz_{code}_{len(a.buf)}"
    a.test_rax_rax()
    a.jnz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int, max_len: int | None = None) -> None:
    ml = (byte_len + 2) if max_len is None else max_len
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", ml))
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarNdisNmr(KevlarTestBase):
    def _assert_entry_ok(self, cp: subprocess.CompletedProcess, summary: dict) -> None:
        self.assertEqual(
            int(summary["driver_entry_status"], 16),
            0,
            json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:],
        )
        self.assertEqual(summary.get("unimplemented_stubs", []), [], json.dumps(summary, indent=2))

    # ------------------------------------------------------------------
    # 1. Memory tag alloc/free cross-interop, GenericObject, CancelId
    # ------------------------------------------------------------------
    def test_ndis_mem_generic_obj_and_cancel_id(self) -> None:
        ndis_fns = [
            "NdisAllocateMemoryWithTag",
            "NdisFreeMemoryWithTag",
            "NdisAllocateMemoryWithTagPriority",
            "NdisFreeMemory",
            "NdisAllocateGenericObject",
            "NdisFreeGenericObject",
            "NdisGeneratePartialCancelId",
        ]
        imports = [("ndis.sys", ndis_fns)]
        data = bytearray(DATA_SIZE)

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # Error case: null out pointer -> 0xC000000D
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x40)
            a.mov_reg_imm64(R8, 0x41424344)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTag"])
            _expect_eax(a, 0xC000000D, 1, "epilog")

            # Error case: Length == 0 -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x41424344)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTag"])
            _expect_eax(a, 0xC000000D, 2, "epilog")

            # Error case: Length > 64 MiB -> 0xC000009A
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.mov_reg_imm64(RDX, 0x04000001)
            a.mov_reg_imm64(R8, 0x41424344)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTag"])
            _expect_eax(a, 0xC000009A, 3, "epilog")

            # Alloc with Tag -> free with NdisFreeMemoryWithTag
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.mov_reg_imm64(RDX, 0x80)
            a.mov_reg_imm64(R8, 0x31474154)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTag"])
            _expect_eax(a, 0, 4, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x000)
            _expect_nonzero_rax(a, 5, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x31474154)
            a.call_iat(iat["ndis.sys!NdisFreeMemoryWithTag"])

            # Cross-free 1: NdisAllocateMemoryWithTag -> NdisFreeMemory
            a.lea_reg_rva(RCX, DATA_RVA + 0x008)
            a.mov_reg_imm64(RDX, 0x60)
            a.mov_reg_imm64(R8, 0x32474154)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTag"])
            _expect_eax(a, 0, 6, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x008)
            _expect_nonzero_rax(a, 7, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x60)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ndis.sys!NdisFreeMemory"])

            # Cross-free 2: NdisAllocateMemoryWithTagPriority -> NdisFreeMemoryWithTag
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x50)
            a.mov_reg_imm64(R8, 0x33474154)
            a.mov_reg_imm64(R9, 16)
            a.call_iat(iat["ndis.sys!NdisAllocateMemoryWithTagPriority"])
            _expect_nonzero_rax(a, 8, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x33474154)
            a.call_iat(iat["ndis.sys!NdisFreeMemoryWithTag"])

            # NdisAllocateGenericObject(DriverObj, tag, 0x10)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x4F4E4547)
            a.mov_reg_imm64(R8, 0x10)
            a.call_iat(iat["ndis.sys!NdisAllocateGenericObject"])
            _expect_nonzero_rax(a, 9, "epilog")
            a.mov_reg_reg(R13, RAX)
            # Check Header.Type == 0x8A, Revision == 1, Size == 0x20
            a.emit(b"\x41\x0F\xB6\x45\x00")  # movzx eax, byte [r13+0]
            _expect_eax(a, 0x8A, 10, "epilog")
            a.emit(b"\x41\x0F\xB6\x45\x01")  # movzx eax, byte [r13+1]
            _expect_eax(a, 1, 11, "epilog")
            a.emit(b"\x41\x0F\xB7\x45\x02")  # movzx eax, word [r13+2]
            _expect_eax(a, 0x20, 12, "epilog")
            # Check DriverObject at +0x18
            a.emit(b"\x49\x8B\x45\x18")  # mov rax, [r13+0x18]
            a.cmp_rax_reg(R12)
            ok_drv = "ok_drv"
            a.jz(ok_drv)
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label(ok_drv)
            # Write to extra space at +0x20
            a.emit(b"\x49\xC7\x45\x20\x37\x13\x00\x00")
            # Free + double-free safe
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ndis.sys!NdisFreeGenericObject"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ndis.sys!NdisFreeGenericObject"])

            # NdisGeneratePartialCancelId: 256 calls -> 1..255 (upper 56 bits zero), wrap to 1
            a.mov_reg_imm64(R14, 1)  # expected = 1
            a.label("cid_loop")
            a.call_iat(iat["ndis.sys!NdisGeneratePartialCancelId"])
            # Upper 56 bits must be 0 and equal R14
            a.cmp_rax_reg(R14)
            ok_cid = "ok_cid"
            a.jz(ok_cid)
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label(ok_cid)
            a.emit(b"\x49\xFF\xC6")  # inc r14
            a.emit(b"\x49\x81\xFE\x00\x01\x00\x00")  # cmp r14, 256
            a.jb("cid_loop")
            # 256th call must wrap to 1 (skipping 0)
            a.call_iat(iat["ndis.sys!NdisGeneratePartialCancelId"])
            _expect_rax(a, 1, 15, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

        img = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), img, driver_name="ndis_mem_test.sys")
            self._assert_entry_ok(cp, summary)

    # ------------------------------------------------------------------
    # 2. Hermetic NdisOpenConfigurationEx / Write / Read (all 5 types) / Close
    # ------------------------------------------------------------------
    def test_ndis_configuration_vreg_hermetic(self) -> None:
        ndis_fns = [
            "NdisOpenConfigurationEx",
            "NdisReadConfiguration",
            "NdisWriteConfiguration",
            "NdisCloseConfiguration",
        ]
        imports = [("ndis.sys", ndis_fns)]
        data = bytearray(DATA_SIZE)
        # Keys
        k_int_len = _put_wstr(data, 0x100, "IntKey")
        k_hex_len = _put_wstr(data, 0x140, "HexKey")
        k_str_len = _put_wstr(data, 0x180, "StrKey")
        k_msz_len = _put_wstr(data, 0x1C0, "MultiKey")
        k_bin_len = _put_wstr(data, 0x200, "BinKey")
        k_miss_len = _put_wstr(data, 0x240, "MissingKey")
        # Values
        v_str_len = _put_wstr(data, 0x300, "KevlarNet")
        msz_raw = "One\x00Two\x00\x00".encode("utf-16le")
        data[0x340 : 0x340 + len(msz_raw)] = msz_raw
        bin_raw = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x42])
        data[0x380 : 0x380 + len(bin_raw)] = bin_raw

        # NDIS_CONFIGURATION_OBJECT bad type at 0x000
        struct.pack_into("<BBH", data, 0x000, 0x80, 1, 0x18)
        # Good NDIS_CONFIGURATION_OBJECT at 0x020
        struct.pack_into("<BBHIQQ", data, 0x020, 0xA9, 1, 0x18, 0, 0x1234, 0)
        # Bad size at 0x040
        struct.pack_into("<BBH", data, 0x040, 0xA9, 1, 0x10)

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)

            # Invalid Type -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.lea_reg_rva(RDX, DATA_RVA + 0x060)
            a.call_iat(iat["ndis.sys!NdisOpenConfigurationEx"])
            _expect_eax(a, 0xC000000D, 1, "epilog")

            # Invalid Size -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x040)
            a.lea_reg_rva(RDX, DATA_RVA + 0x060)
            a.call_iat(iat["ndis.sys!NdisOpenConfigurationEx"])
            _expect_eax(a, 0xC000000D, 2, "epilog")

            # Valid open
            a.lea_reg_rva(RCX, DATA_RVA + 0x020)
            a.lea_reg_rva(RDX, DATA_RVA + 0x060)
            a.call_iat(iat["ndis.sys!NdisOpenConfigurationEx"])
            _expect_eax(a, 0, 3, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x060)
            _expect_nonzero_rax(a, 4, "epilog")
            a.mov_reg_reg(R12, RAX)  # ConfigHandle

            # Init UNICODE_STRINGs
            _init_us(a, DATA_RVA + 0x400, DATA_RVA + 0x100, k_int_len)
            _init_us(a, DATA_RVA + 0x410, DATA_RVA + 0x140, k_hex_len)
            _init_us(a, DATA_RVA + 0x420, DATA_RVA + 0x180, k_str_len)
            _init_us(a, DATA_RVA + 0x430, DATA_RVA + 0x1C0, k_msz_len)
            _init_us(a, DATA_RVA + 0x440, DATA_RVA + 0x200, k_bin_len)
            _init_us(a, DATA_RVA + 0x450, DATA_RVA + 0x240, k_miss_len)

            # Write Integer (0) = 12345
            a.lea_reg_rva(RAX, DATA_RVA + 0x500)
            a.emit(b"\xC7\x00" + struct.pack("<I", 0))
            a.emit(b"\xC7\x40\x08" + struct.pack("<I", 12345))
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x400)
            a.mov_reg_reg(R9, RAX)
            a.call_iat(iat["ndis.sys!NdisWriteConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 5, "epilog")

            # Write HexInteger (1) = 0xCAFEBABE
            a.lea_reg_rva(RAX, DATA_RVA + 0x500)
            a.emit(b"\xC7\x00" + struct.pack("<I", 1))
            a.emit(b"\xC7\x40\x08" + struct.pack("<I", 0xCAFEBABE))
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x410)
            a.mov_reg_reg(R9, RAX)
            a.call_iat(iat["ndis.sys!NdisWriteConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 6, "epilog")

            # Write String (2) = "KevlarNet"
            _init_us(a, DATA_RVA + 0x508, DATA_RVA + 0x300, v_str_len)
            a.lea_reg_rva(RAX, DATA_RVA + 0x500)
            a.emit(b"\xC7\x00" + struct.pack("<I", 2))
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x420)
            a.mov_reg_reg(R9, RAX)
            a.call_iat(iat["ndis.sys!NdisWriteConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 7, "epilog")

            # Write MultiString (3) = "One\0Two\0\0"
            _init_us(a, DATA_RVA + 0x508, DATA_RVA + 0x340, len(msz_raw), len(msz_raw))
            a.lea_reg_rva(RAX, DATA_RVA + 0x500)
            a.emit(b"\xC7\x00" + struct.pack("<I", 3))
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x430)
            a.mov_reg_reg(R9, RAX)
            a.call_iat(iat["ndis.sys!NdisWriteConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 8, "epilog")

            # Write Binary (4) = DE AD BE EF 42
            a.lea_reg_rva(RAX, DATA_RVA + 0x500)
            a.emit(b"\xC7\x00" + struct.pack("<I", 4))
            a.emit(b"\x66\xC7\x40\x08" + struct.pack("<H", len(bin_raw)))
            a.lea_reg_rva(R10, DATA_RVA + 0x380)
            a.emit(b"\x4C\x89\x50\x10")
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x440)
            a.mov_reg_reg(R9, RAX)
            a.call_iat(iat["ndis.sys!NdisWriteConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 9, "epilog")

            # Read Integer (0)
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x400)
            a.mov_reg_imm64(RAX, 0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0, 10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x8B\x40\x08")
            _expect_eax(a, 12345, 11, "epilog")

            # Read HexInteger (1)
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x410)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x8B\x40\x08")
            _expect_eax(a, 0xCAFEBABE, 12, "epilog")

            # Read String (2) -> check Length & first wchar 'K'
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x420)
            a.mov_reg_imm64(RAX, 2)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x0F\xB7\x40\x08")  # movzx eax, word [rax+8] (Length)
            _expect_eax(a, v_str_len, 13, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x48\x8B\x40\x10")  # Buffer
            a.emit(b"\x0F\xB7\x00")
            _expect_eax(a, ord("K"), 14, "epilog")

            # Read MultiString (3) -> check Length
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x430)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x0F\xB7\x40\x08")
            _expect_eax(a, len(msz_raw), 15, "epilog")

            # Read Binary (4) -> check Length & first dword 0xEFBEADDE
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x440)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x0F\xB7\x40\x08")
            _expect_eax(a, len(bin_raw), 16, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x608)
            a.emit(b"\x48\x8B\x40\x10")
            a.emit(b"\x8B\x00")
            _expect_eax(a, 0xEFBEADDE, 17, "epilog")

            # Missing key -> 0xC0000001
            a.lea_reg_rva(RCX, DATA_RVA + 0x600)
            a.lea_reg_rva(RDX, DATA_RVA + 0x608)
            a.mov_reg_reg(R8, R12)
            a.lea_reg_rva(R9, DATA_RVA + 0x450)
            a.mov_reg_imm64(RAX, 0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisReadConfiguration"])
            a.emit(b"\x8B\x05" + struct.pack("<i", (DATA_RVA + 0x600) - (a.rva + 6)))
            _expect_eax(a, 0xC0000001, 18, "epilog")

            # Close
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ndis.sys!NdisCloseConfiguration"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

        img = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), img, driver_name="ndis_cfg_test.sys")
            self._assert_entry_ok(cp, summary)
            regvals = list(Path(td).rglob("*.regval"))
            self.assertGreaterEqual(len(regvals), 5, f"Expected >=5 hermetic .regval files in vreg, got {regvals}")
            self.assertTrue(any("NdisConfig" in str(p) for p in regvals), f"Expected NdisConfig vreg path, got {regvals}")

    # ------------------------------------------------------------------
    # 3. Retreat/Advance (backfill, prepend, rollback), GetDataBuffer, Clone, MSleep
    # ------------------------------------------------------------------
    def test_ndis_retreat_advance_getdata_clone_sleep(self) -> None:
        ndis_fns = [
            "NdisGetDataBuffer",
            "NdisRetreatNetBufferDataStart",
            "NdisAdvanceNetBufferDataStart",
            "NdisRetreatNetBufferListDataStart",
            "NdisAdvanceNetBufferListDataStart",
            "NdisAllocateCloneNetBufferList",
            "NdisFreeCloneNetBufferList",
            "NdisMSleep",
        ]
        ntos_fns = ["IoAllocateMdl", "MmBuildMdlForNonPagedPool", "IoFreeMdl"]
        imports = [("ndis.sys", ndis_fns), ("ntoskrnl.exe", ntos_fns)]
        data = bytearray(DATA_SIZE)
        # Buffers for MDLs (aligned to 0x10 inside DATA_RVA)
        data[0x100:0x110] = b"\x00\x01\x02\x03\x04\x05\x06\x07\xAA\xBB\xCC\xDD\x11\x22\x33\x44"
        data[0x120:0x128] = b"\x55\x66\x77\x88\x99\x00\x11\x22"
        # NB0 at 0x200, NB1 at 0x300, NBL at 0x400
        # Alloc counter at 0x500, Free counter at 0x508, CustomMDL buffer at 0x600

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)

            # Allocate MDL0 over 0x100 (16 bytes), MDL1 over 0x120 (8 bytes)
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.mov_reg_imm64(RDX, 16)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ntoskrnl.exe!IoAllocateMdl"])
            _expect_nonzero_rax(a, 1, "epilog")
            a.mov_reg_reg(R12, RAX)  # MDL0
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ntoskrnl.exe!MmBuildMdlForNonPagedPool"])

            a.lea_reg_rva(RCX, DATA_RVA + 0x120)
            a.mov_reg_imm64(RDX, 8)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ntoskrnl.exe!IoAllocateMdl"])
            _expect_nonzero_rax(a, 2, "epilog")
            a.mov_reg_reg(R13, RAX)  # MDL1
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["ntoskrnl.exe!MmBuildMdlForNonPagedPool"])

            # Chain MDL0 -> MDL1
            a.emit(b"\x4D\x89\x2C\x24")  # mov [r12], r13

            # Setup NB0 at DATA_RVA+0x200: CurrentMdl=MDL0, CurrentMdlOffset=8, DataLength=16, MdlChain=MDL0, DataOffset=8
            a.lea_reg_rva(R14, DATA_RVA + 0x200)
            a.emit(b"\x4D\x89\x66\x08")  # CurrentMdl = MDL0
            a.emit(b"\x41\xC7\x46\x10\x08\x00\x00\x00")  # CurrentMdlOffset = 8
            a.emit(b"\x41\xC7\x46\x18\x10\x00\x00\x00")  # DataLength = 16
            a.emit(b"\x4D\x89\x66\x20")  # MdlChain = MDL0
            a.emit(b"\x41\xC7\x46\x28\x08\x00\x00\x00")  # DataOffset = 8

            # NdisGetDataBuffer fast path (4 bytes, no align) -> returns MDL0_VA + 8
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 4)
            a.lea_reg_rva(R8, DATA_RVA + 0x700)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisGetDataBuffer"])
            _expect_nonzero_rax(a, 3, "epilog")
            a.emit(b"\x8B\x00")
            _expect_eax(a, 0xDDCCBBAA, 4, "epilog")

            # NdisGetDataBuffer alignment mismatch (AlignMultiple=16, AlignOffset=0 on offset 8) -> returns Storage!
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 4)
            a.lea_reg_rva(R8, DATA_RVA + 0x700)
            a.mov_reg_imm64(R9, 16)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisGetDataBuffer"])
            a.lea_reg_rva(R11, DATA_RVA + 0x700)
            a.cmp_rax_reg(R11)
            ok_aln = "ok_aln"
            a.jz(ok_aln)
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label(ok_aln)
            a.emit(b"\x8B\x00")
            _expect_eax(a, 0xDDCCBBAA, 6, "epilog")

            # NdisGetDataBuffer cross-MDL gather (12 bytes across MDL0[8..16] + MDL1[0..4])
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 12)
            a.lea_reg_rva(R8, DATA_RVA + 0x720)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisGetDataBuffer"])
            a.emit(b"\x8B\x40\x08")  # last 4 bytes from MDL1
            _expect_eax(a, 0x88776655, 7, "epilog")

            # Retreat fast backfill (delta=4 <= CurrentMdlOffset=8)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 4)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisRetreatNetBufferDataStart"])
            _expect_eax(a, 0, 8, "epilog")
            a.emit(b"\x41\x8B\x46\x10")  # CurrentMdlOffset == 4
            _expect_eax(a, 4, 9, "epilog")
            a.emit(b"\x41\x8B\x46\x18")  # DataLength == 20
            _expect_eax(a, 20, 10, "epilog")

            # Retreat slow prepend path (delta=12 > CurrentMdlOffset=4 -> prepends new MDL!)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 12)
            a.mov_reg_imm64(R8, 8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisRetreatNetBufferDataStart"])
            _expect_eax(a, 0, 11, "epilog")
            a.emit(b"\x49\x8B\x46\x20")  # MdlChain != MDL0
            a.cmp_rax_reg(R12)
            ok_prep = "ok_prep"
            a.jnz(ok_prep)
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label(ok_prep)

            # Advance with FreeMdl=TRUE (delta=12) -> pops prepended MDL and restores MdlChain == MDL0!
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 12)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ndis.sys!NdisAdvanceNetBufferDataStart"])
            a.emit(b"\x49\x8B\x46\x20")
            a.cmp_rax_reg(R12)
            ok_rest = "ok_rest"
            a.jz(ok_rest)
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label(ok_rest)

            # Setup NBL with 2 NBs (NB0 -> NB1) for rollback test
            a.lea_reg_rva(R15, DATA_RVA + 0x300)  # NB1
            a.emit(b"\x4D\x89\x6F\x08")  # CurrentMdl = MDL1
            a.emit(b"\x41\xC7\x47\x10\x00\x00\x00\x00")
            a.emit(b"\x41\xC7\x47\x18\x08\x00\x00\x00")
            a.emit(b"\x4D\x89\x6F\x20")  # MdlChain = MDL1
            a.emit(b"\x41\xC7\x47\x28\x00\x00\x00\x00")
            # Link NB0.Next = NB1, NB0.CurrentMdlOffset = 0
            a.emit(b"\x4D\x89\x3E")  # [r14] = r15
            a.emit(b"\x41\xC7\x46\x10\x00\x00\x00\x00")
            a.emit(b"\x41\xC7\x46\x28\x00\x00\x00\x00")
            # NBL at DATA_RVA+0x400: FirstNetBuffer = NB0
            a.lea_reg_rva(RAX, DATA_RVA + 0x400)
            a.emit(b"\x4C\x89\x70\x08")

            # NdisRetreatNetBufferListDataStart with custom AllocateMdl (succeeds once, fails on 2nd!)
            a.lea_reg_rva(RCX, DATA_RVA + 0x400)
            a.mov_reg_imm64(RDX, 8)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "custom_alloc_mdl")
            a.lea_reg_label(RAX, "custom_free_mdl")
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ndis.sys!NdisRetreatNetBufferListDataStart"])
            _expect_eax(a, 0xC000009A, 14, "epilog")
            # Verify FreeMdl called once for rollback and NB0.MdlChain restored to MDL0
            a.mov_rax_rva64(DATA_RVA + 0x508)
            _expect_rax(a, 1, 15, "epilog")
            a.emit(b"\x49\x8B\x46\x20")
            a.cmp_rax_reg(R12)
            ok_rb = "ok_rb"
            a.jz(ok_rb)
            a.mov_reg_imm64(RAX, 0xC0000F10)
            a.jmp_label("epilog")
            a.label(ok_rb)

            # Clone NBL + verify ParentNetBufferList (+0x18) + shared MdlChain + FreeClone doesn't touch original
            a.lea_reg_rva(RCX, DATA_RVA + 0x400)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ndis.sys!NdisAllocateCloneNetBufferList"])
            _expect_nonzero_rax(a, 17, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.emit(b"\x48\x8B\x43\x18")  # Clone.ParentNetBufferList == OriginalNbl
            a.lea_reg_rva(R11, DATA_RVA + 0x400)
            a.cmp_rax_reg(R11)
            ok_par = "ok_par"
            a.jz(ok_par)
            a.mov_reg_imm64(RAX, 0xC0000F12)
            a.jmp_label("epilog")
            a.label(ok_par)
            a.emit(b"\x48\x8B\x43\x08")  # Clone.FirstNetBuffer
            _expect_nonzero_rax(a, 19, "epilog")
            a.emit(b"\x48\x8B\x40\x20")  # Clone.FirstNetBuffer.MdlChain == MDL0
            a.cmp_rax_reg(R12)
            ok_sh = "ok_sh"
            a.jz(ok_sh)
            a.mov_reg_imm64(RAX, 0xC0000F14)
            a.jmp_label("epilog")
            a.label(ok_sh)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["ndis.sys!NdisFreeCloneNetBufferList"])
            # Original NBL FirstNetBuffer still == NB0
            a.mov_rax_rva64(DATA_RVA + 0x408)
            a.cmp_rax_reg(R14)
            ok_orig = "ok_orig"
            a.jz(ok_orig)
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label(ok_orig)

            # NdisMSleep(50000)
            a.mov_reg_imm64(RCX, 50000)
            a.call_iat(iat["ndis.sys!NdisMSleep"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

            # custom_alloc_mdl(ULONG* BufferSize): returns fake MDL on 1st call, NULL on 2nd
            a.label("custom_alloc_mdl")
            a.mov_rax_rva64(DATA_RVA + 0x500)
            a.test_rax_rax()
            a.jnz("alloc_fail")
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x500)
            a.lea_reg_rva(RAX, DATA_RVA + 0x600)
            # ByteCount = 8 at +0x28
            a.emit(b"\xC7\x40\x28\x08\x00\x00\x00")
            a.ret()
            a.label("alloc_fail")
            a.xor_reg_reg(RAX)
            a.ret()

            # custom_free_mdl(PMDL Mdl): increments counter at 0x508
            a.label("custom_free_mdl")
            a.mov_rax_rva64(DATA_RVA + 0x508)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x508)
            a.ret()

        img = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), img, driver_name="ndis_nb_test.sys")
            self._assert_entry_ok(cp, summary)

    # ------------------------------------------------------------------
    # 4. Full NMR handshake: client-first, provider-first, mismatch, sync/async detach
    # ------------------------------------------------------------------
    def test_nmr_handshake_sync_and_async_detach(self) -> None:
        nmr_fns = [
            "NmrRegisterClient",
            "NmrDeregisterClient",
            "NmrWaitForClientDeregisterComplete",
            "NmrRegisterProvider",
            "NmrDeregisterProvider",
            "NmrWaitForProviderDeregisterComplete",
            "NmrClientAttachProvider",
            "NmrProviderDetachClientComplete",
            "NmrClientDetachProviderComplete",
        ]
        imports = [("netio.sys", nmr_fns)]
        data = bytearray(DATA_SIZE)
        # Matching NPIID at 0x000, non-matching at 0x010
        data[0x000:0x010] = bytes(range(0x10, 0x20))
        data[0x010:0x020] = bytes(range(0x30, 0x40))
        # Counters:
        # 0x500: client_attach count
        # 0x508: provider_attach count
        # 0x510: client_detach count
        # 0x518: provider_detach count
        # 0x520: client_cleanup count
        # 0x528: provider_cleanup count
        # 0x530: saved binding handle
        # 0x538: async mode flag (0=sync, 1=async pending)
        # 0x540: out prov bind ctx
        # 0x548: out prov dispatch

        def build(a: Asm64, iat: dict[str, int]) -> None:
            _prolog(a, 0x60)

            def init_chars(base_rva: int, npiid_rva: int, attach_lbl: str, detach_lbl: str, cleanup_lbl: str) -> None:
                a.lea_reg_rva(RAX, base_rva)
                a.emit(b"\x66\xC7\x00\x00\x00")       # Version = 0
                a.emit(b"\x66\xC7\x40\x02\x48\x00")   # Length = 0x48
                a.lea_reg_label(R10, attach_lbl)
                a.emit(b"\x4C\x89\x50\x08")
                a.lea_reg_label(R10, detach_lbl)
                a.emit(b"\x4C\x89\x50\x10")
                a.lea_reg_label(R10, cleanup_lbl)
                a.emit(b"\x4C\x89\x50\x18")
                a.emit(b"\x66\xC7\x40\x20\x00\x00")   # Inst.Version = 0
                a.emit(b"\x66\xC7\x40\x22\x28\x00")   # Inst.Size = 0x28
                a.lea_reg_rva(R10, npiid_rva)
                a.emit(b"\x4C\x89\x50\x28")           # Inst.NpiId

            # Init Client1 chars (matching NPIID) at 0x100
            init_chars(DATA_RVA + 0x100, DATA_RVA + 0x000, "cli_attach", "cli_detach", "cli_cleanup")
            # Init Provider1 chars (matching NPIID) at 0x180
            init_chars(DATA_RVA + 0x180, DATA_RVA + 0x000, "prov_attach", "prov_detach", "prov_cleanup")
            # Init ProviderBad chars (non-matching NPIID) at 0x200
            init_chars(DATA_RVA + 0x200, DATA_RVA + 0x010, "prov_attach", "prov_detach", "prov_cleanup")

            # --- Phase A: Client-first + mismatch ignored + sync detach ---
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.mov_reg_imm64(RDX, 0xC100)
            a.lea_reg_rva(R8, DATA_RVA + 0x400)
            a.call_iat(iat["netio.sys!NmrRegisterClient"])
            _expect_eax(a, 0, 1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x400)
            _expect_nonzero_rax(a, 2, "epilog")
            a.mov_reg_reg(R12, RAX)  # Client1 handle

            # Non-matching provider must NOT attach
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.mov_reg_imm64(RDX, 0xBAD0)
            a.lea_reg_rva(R8, DATA_RVA + 0x410)
            a.call_iat(iat["netio.sys!NmrRegisterProvider"])
            _expect_eax(a, 0, 3, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x500)
            _expect_rax(a, 0, 4, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x410)
            a.mov_reg_reg(R14, RAX)  # BadProv handle

            # Wipe Client1 chars buffer after registration to verify deep-copy snapshot!
            a.lea_reg_rva(RAX, DATA_RVA + 0x100)
            a.xor_reg_reg(R10)
            a.emit(b"\x4C\x89\x50\x28")  # zero NpiId ptr in caller struct

            # Register matching Provider1 -> triggers attach handshake
            a.lea_reg_rva(RCX, DATA_RVA + 0x180)
            a.mov_reg_imm64(RDX, 0xF100)
            a.lea_reg_rva(R8, DATA_RVA + 0x408)
            a.call_iat(iat["netio.sys!NmrRegisterProvider"])
            _expect_eax(a, 0, 5, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x408)
            a.mov_reg_reg(R13, RAX)  # Prov1 handle
            a.mov_rax_rva64(DATA_RVA + 0x500)
            _expect_rax(a, 1, 6, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x508)
            _expect_rax(a, 1, 7, "epilog")

            # Sync detach via NmrDeregisterClient -> returns 0, cleanups fired once
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrDeregisterClient"])
            _expect_eax(a, 0, 8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x520)
            _expect_rax(a, 1, 9, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x528)
            _expect_rax(a, 1, 10, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrWaitForClientDeregisterComplete"])
            _expect_eax(a, 0, 11, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrDeregisterProvider"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrWaitForProviderDeregisterComplete"])
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["netio.sys!NmrDeregisterProvider"])
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["netio.sys!NmrWaitForProviderDeregisterComplete"])

            # --- Phase B: Provider-first + async STATUS_PENDING detach ---
            # Re-init Client1 chars, enable async mode
            init_chars(DATA_RVA + 0x100, DATA_RVA + 0x000, "cli_attach", "cli_detach", "cli_cleanup")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(DATA_RVA + 0x538)

            a.lea_reg_rva(RCX, DATA_RVA + 0x180)
            a.mov_reg_imm64(RDX, 0xF200)
            a.lea_reg_rva(R8, DATA_RVA + 0x408)
            a.call_iat(iat["netio.sys!NmrRegisterProvider"])
            _expect_eax(a, 0, 12, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x408)
            a.mov_reg_reg(R13, RAX)

            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.mov_reg_imm64(RDX, 0xC200)
            a.lea_reg_rva(R8, DATA_RVA + 0x400)
            a.call_iat(iat["netio.sys!NmrRegisterClient"])
            _expect_eax(a, 0, 13, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x400)
            a.mov_reg_reg(R12, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x500)
            _expect_rax(a, 2, 14, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x508)
            _expect_rax(a, 2, 15, "epilog")

            # Async detach: ClientDetachProvider returns STATUS_PENDING (0x103)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrDeregisterClient"])
            _expect_eax(a, 0x103, 16, "epilog")
            # Cleanups must NOT have fired yet (still 1)
            a.mov_rax_rva64(DATA_RVA + 0x520)
            _expect_rax(a, 1, 17, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x528)
            _expect_rax(a, 1, 18, "epilog")

            # Complete async detach -> cleanups fire once (now 2!)
            a.mov_rax_rva64(DATA_RVA + 0x530)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["netio.sys!NmrClientDetachProviderComplete"])
            a.mov_rax_rva64(DATA_RVA + 0x520)
            _expect_rax(a, 2, 19, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x528)
            _expect_rax(a, 2, 20, "epilog")

            # WaitFor must NOT double-fire cleanups
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrWaitForClientDeregisterComplete"])
            _expect_eax(a, 0, 21, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x520)
            _expect_rax(a, 2, 22, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrDeregisterProvider"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrWaitForProviderDeregisterComplete"])

            # --- Phase C: Offline WaitFor finalizes uncompleted pending detach once ---
            a.lea_reg_rva(RCX, DATA_RVA + 0x180)
            a.mov_reg_imm64(RDX, 0xF300)
            a.lea_reg_rva(R8, DATA_RVA + 0x408)
            a.call_iat(iat["netio.sys!NmrRegisterProvider"])
            a.mov_rax_rva64(DATA_RVA + 0x408)
            a.mov_reg_reg(R13, RAX)
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.mov_reg_imm64(RDX, 0xC300)
            a.lea_reg_rva(R8, DATA_RVA + 0x400)
            a.call_iat(iat["netio.sys!NmrRegisterClient"])
            a.mov_rax_rva64(DATA_RVA + 0x400)
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrDeregisterClient"])
            _expect_eax(a, 0x103, 23, "epilog")
            # Directly wait without calling Complete -> offline finalize runs cleanups (now 3!)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["netio.sys!NmrWaitForClientDeregisterComplete"])
            _expect_eax(a, 0, 24, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x520)
            _expect_rax(a, 3, 25, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x528)
            _expect_rax(a, 3, 26, "epilog")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrDeregisterProvider"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["netio.sys!NmrWaitForProviderDeregisterComplete"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            _epilog(a, 0x60)

            # ClientAttachProvider(BindingHandle, ClientCtx, ProvRegInst)
            a.label("cli_attach")
            a.sub_rsp(0x38)
            a.mov_rax_rva64(DATA_RVA + 0x500)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x500)
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(DATA_RVA + 0x530)  # save BindingHandle
            # Call NmrClientAttachProvider(BindingHandle, 0xCC01, 0xDD01, &OutProvCtx, &OutProvDisp)
            a.mov_reg_imm64(RDX, 0xCC01)
            a.mov_reg_imm64(R8, 0xDD01)
            a.lea_reg_rva(R9, DATA_RVA + 0x540)
            a.lea_reg_rva(RAX, DATA_RVA + 0x548)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["netio.sys!NmrClientAttachProvider"])
            a.add_rsp(0x38)
            a.ret()

            # ProviderAttachClient(BindingHandle, ProvCtx, CliRegInst, CliBindCtx, CliDisp, OutProvCtx, OutProvDisp)
            a.label("prov_attach")
            a.mov_rax_rva64(DATA_RVA + 0x508)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x508)
            # Write *OutProvCtx = 0xAA02, *OutProvDisp = 0xBB02 (args 6 & 7 at [rsp+0x30] and [rsp+0x38])
            a.emit(b"\x48\x8B\x44\x24\x30")
            a.mov_reg_imm64(R10, 0xAA02)
            a.emit(b"\x4C\x89\x10")
            a.emit(b"\x48\x8B\x44\x24\x38")
            a.mov_reg_imm64(R10, 0xBB02)
            a.emit(b"\x4C\x89\x10")
            a.xor_reg_reg(RAX)
            a.ret()

            # ClientDetachProvider(ClientBindCtx)
            a.label("cli_detach")
            a.mov_rax_rva64(DATA_RVA + 0x510)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x510)
            a.mov_rax_rva64(DATA_RVA + 0x538)
            a.test_rax_rax()
            a.jz("cli_detach_sync")
            a.mov_reg_imm64(RAX, 0x103)  # STATUS_PENDING
            a.ret()
            a.label("cli_detach_sync")
            a.xor_reg_reg(RAX)
            a.ret()

            # ProviderDetachClient(ProvBindCtx)
            a.label("prov_detach")
            a.mov_rax_rva64(DATA_RVA + 0x518)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x518)
            a.xor_reg_reg(RAX)
            a.ret()

            # ClientCleanupBindingContext(ClientBindCtx)
            a.label("cli_cleanup")
            a.mov_rax_rva64(DATA_RVA + 0x520)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x520)
            a.ret()

            # ProviderCleanupBindingContext(ProvBindCtx)
            a.label("prov_cleanup")
            a.mov_rax_rva64(DATA_RVA + 0x528)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(DATA_RVA + 0x528)
            a.ret()

        img = build_multi_dll_sys(imports, build, bytes(data))
        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), img, driver_name="nmr_handshake_test.sys")
            self._assert_entry_ok(cp, summary)


if __name__ == "__main__":
    unittest.main()
