#!/usr/bin/env python3
"""Synthetic PE64 regression tests for ISA/AVX/crypto fixes, paging write-through, sync, ABI & query fixes."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX, RBX, RCX, RDX, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX, RBX, RCX, RDX, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )

# Minimal FIPS-197 S-box for computing golden AESKEYGENASSIST output.
_AES_SBOX = (
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
)


def _sub_word(w: int) -> int:
    return (
        _AES_SBOX[w & 0xFF]
        | (_AES_SBOX[(w >> 8) & 0xFF] << 8)
        | (_AES_SBOX[(w >> 16) & 0xFF] << 16)
        | (_AES_SBOX[(w >> 24) & 0xFF] << 24)
    )


def _ror32(w: int, n: int) -> int:
    return ((w >> n) | (w << (32 - n))) & 0xFFFFFFFF


def _aeskeygenassist(src: bytes, rcon: int) -> bytes:
    _, x1, _, x3 = struct.unpack("<4I", src)
    sx1, sx3 = _sub_word(x1), _sub_word(x3)
    return struct.pack("<4I", sx1, _ror32(sx1, 8) ^ rcon, sx3, _ror32(sx3, 8) ^ rcon)


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _build_seh_driver(
    imports: list[str],
    code_fn,
    data_blob: bytes = b"",
    scope_specs: list[tuple[str, str, str]] | None = None,
) -> bytes:
    """Build a synthetic driver with optional __C_specific_handler SEH scope(s)."""
    def unwind_builder(asm: Asm64, iat: dict[str, int], unw_rva: int):
        # Note: Unicorn resolves handler RVA as ImageBase + ExceptionHandlerRva -> point to jmp qword ptr [iat]
        unw = bytearray()
        unw += struct.pack("<BBBB", 0x09, 0x00, 0x00, 0x00)
        unw += struct.pack("<I", asm.labels["csh_thunk"])
        unw += struct.pack("<I", len(scope_specs or []))
        for t_start, t_end, h_lbl in scope_specs or []:
            unw += struct.pack("<IIII", asm.labels[t_start], asm.labels[t_end], 1, asm.labels[h_lbl])
        entries = [(asm.labels["fn_begin"], asm.labels["fn_end"], unw_rva)]
        return bytes(unw), entries

    def wrapped_code(asm: Asm64, iat: dict[str, int]) -> int:
        res = code_fn(asm, iat)
        if scope_specs:
            asm.label("csh_thunk")
            disp = iat["__C_specific_handler"] - (asm.rva + 6)
            asm.emit(b"\xFF\x25" + struct.pack("<i", disp))
        return res

    return build_synthetic_sys(
        imports, wrapped_code, data_blob=data_blob,
        unwind_builder=unwind_builder if scope_specs else None,
    )


def _emit_memcmp16_fail(a: Asm64, buf1_rva: int, buf2_rva: int, code: int, epilog: str) -> None:
    """Compare 16 bytes at buf1_rva vs buf2_rva; jump to epilog with rax=code on mismatch."""
    a.lea_reg_rva(RCX, buf1_rva)
    a.lea_reg_rva(RDX, buf2_rva)
    a.emit(b"\x48\x8B\x01\x48\x3B\x02")  # mov rax,[rcx]; cmp rax,[rdx]
    ok1 = f"_m16a_{len(a.buf)}"
    a.jz(ok1)
    a.mov_reg_imm64(RAX, code)
    a.jmp_label(epilog)
    a.label(ok1)
    a.emit(b"\x48\x8B\x41\x08\x48\x3B\x42\x08")  # mov rax,[rcx+8]; cmp rax,[rdx+8]
    ok2 = f"_m16b_{len(a.buf)}"
    a.jz(ok2)
    a.mov_reg_imm64(RAX, code)
    a.jmp_label(epilog)
    a.label(ok2)


def _emit_memcmp32_fail(a: Asm64, buf1_rva: int, buf2_rva: int, code: int, epilog: str) -> None:
    _emit_memcmp16_fail(a, buf1_rva, buf2_rva, code, epilog)
    _emit_memcmp16_fail(a, buf1_rva + 16, buf2_rva + 16, code | 0x100, epilog)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarIsaPagingAndSyncFixes(KevlarTestBase):
    def _run_ok(self, sys_bytes: bytes, extra_args: list[str] | None = None, name: str = "t.sys") -> dict:
        with tempfile.TemporaryDirectory(prefix="kevlar_iter3_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=extra_args, driver_name=name)
            raw_st = summary.get("driver_entry_status")
            st_int = int(raw_st, 16) if isinstance(raw_st, str) else int(raw_st or -1)
            self.assertEqual(
                st_int, 0,
                f"{name} failed: status={raw_st!r} "
                f"stop={summary.get('stop_reason')}\nSTDOUT:\n{cp.stdout[-3000:]}\nSTDERR:\n{cp.stderr[-1000:]}",
            )
            return summary

    def test_01_aeskeygenassist_ror8_and_vex128_crypto(self) -> None:
        src = bytes(range(0x10, 0x20))
        key = bytes(range(0xA0, 0xB0))
        exp_kga = _aeskeygenassist(src, 0x01)
        data = bytearray(0x600)
        data[0x000:0x010] = src
        data[0x010:0x020] = key
        data[0x020:0x030] = exp_kga
        data[0x040:0x060] = b"\xAA" * 32  # poison YMM upper lane
        # PCLMULQDQ imm=0x00: 0x0000000000000005 * 0x0000000000000003 = 0xF (in GF(2))
        data[0x080:0x090] = struct.pack("<QQ", 0x5, 0x0)
        data[0x090:0x0A0] = struct.pack("<QQ", 0x3, 0x0)
        data[0x0A0:0x0B0] = struct.pack("<QQ", 0xF, 0x0)
        data[0x0C0:0x0D0] = b"\x00" * 16

        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            # Load poison into YMM0
            a.lea_reg_rva(RCX, 0x3040)
            a.emit(b"\xC5\xFE\x6F\x01")  # vmovdqu ymm0, [rcx]
            # Legacy SSE AESKEYGENASSIST xmm1, [src], 0x01
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x66\x0F\x3A\xDF\x09\x01")  # aeskeygenassist xmm1, [rcx], 1
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFA\x7F\x0A")  # vmovdqu [rdx], xmm1
            _emit_memcmp16_fail(a, 0x3200, 0x3020, 0xC0000101, "fail")

            # VEX-128 VAESKEYGENASSIST xmm0, [src], 0x01 (must zero YMM0[255:128])
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC4\xE3\x79\xDF\x01\x01")  # vaeskeygenassist xmm0, [rcx], 1
            a.lea_reg_rva(RDX, 0x3220)
            a.emit(b"\xC5\xFE\x7F\x02")  # vmovdqu [rdx], ymm0
            _emit_memcmp16_fail(a, 0x3220, 0x3020, 0xC0000102, "fail")
            _emit_memcmp16_fail(a, 0x3230, 0x30C0, 0xC0000103, "fail")

            # VEX-128 VAESIMC / VAESENC / VAESENCLAST / VAESDEC / VAESDECLAST all zero upper lane
            a.lea_reg_rva(RCX, 0x3040)
            a.emit(b"\xC5\xFE\x6F\x01")  # vmovdqu ymm0, [poison]
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC4\xE2\x79\xDB\x01")  # vaesimc xmm0, [rcx]
            a.lea_reg_rva(RDX, 0x3240)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp16_fail(a, 0x3250, 0x30C0, 0xC0000104, "fail")

            # VAESENC then check upper zero; compare with roundtrip VAESDEC on last/enc
            a.lea_reg_rva(RCX, 0x3040)
            a.emit(b"\xC5\xFE\x6F\x01")  # poison ymm0
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFA\x6F\x09")  # vmovdqu xmm1, [src]
            a.lea_reg_rva(RCX, 0x3010)
            a.emit(b"\xC4\xE2\x71\xDC\x01")  # vaesenc xmm0, xmm1, [key]
            a.lea_reg_rva(RDX, 0x3260)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp16_fail(a, 0x3270, 0x30C0, 0xC0000105, "fail")

            # VPCLMULQDQ xmm0, xmm1, xmm2, 0x00 (with poisoned ymm0)
            a.lea_reg_rva(RCX, 0x3040)
            a.emit(b"\xC5\xFE\x6F\x01")  # poison ymm0
            a.lea_reg_rva(RCX, 0x3080)
            a.emit(b"\xC5\xFA\x6F\x09")  # xmm1 = 5
            a.lea_reg_rva(RCX, 0x3090)
            a.emit(b"\xC5\xFA\x6F\x11")  # xmm2 = 3
            a.emit(b"\xC4\xE3\x71\x44\xC2\x00")  # vpclmulqdq xmm0, xmm1, xmm2, 0
            a.lea_reg_rva(RDX, 0x3280)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp16_fail(a, 0x3280, 0x30A0, 0xC0000106, "fail")
            _emit_memcmp16_fail(a, 0x3290, 0x30C0, 0xC0000107, "fail")

            # VAESENCLAST + VAESDECLAST (with zero key, InvSubBytes(InvShiftRows(SubBytes(ShiftRows(x)))) == x)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFA\x6F\x09")  # xmm1 = src
            a.lea_reg_rva(RCX, 0x30C0)
            a.emit(b"\xC4\xE2\x71\xDD\x01")  # vaesenclast xmm0, xmm1, [zero]
            a.emit(b"\xC4\xE2\x79\xDF\x11")  # vaesdeclast xmm2, xmm0, [zero]
            a.lea_reg_rva(RDX, 0x32A0)
            a.emit(b"\xC5\xFE\x7F\x12")
            _emit_memcmp16_fail(a, 0x32A0, 0x3000, 0xC0000108, "fail")
            _emit_memcmp16_fail(a, 0x32B0, 0x30C0, 0xC0000109, "fail")

            a.xor_reg_reg(RAX)
            a.label("fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys([], build, bytes(data)), name="t01_aes_vex.sys")

    def test_02_vpalignr_edge_imms_and_xmm_ymm(self) -> None:
        s1 = bytes(range(0x10, 0x30))
        s2 = bytes(range(0x80, 0xA0))
        def exp_palignr(a: bytes, b: bytes, imm: int, lanes: int) -> bytes:
            out = bytearray()
            for h in range(lanes):
                cat = b[h * 16 : (h + 1) * 16] + a[h * 16 : (h + 1) * 16]
                lane = bytearray(16)
                if imm < 32:
                    n = min(32 - imm, 16)
                    lane[:n] = cat[imm : imm + n]
                out += lane
            return bytes(out)

        data = bytearray(0x600)
        data[0x000:0x020] = s1
        data[0x020:0x040] = s2
        data[0x040:0x060] = exp_palignr(s1, s2, 0, 2)
        data[0x060:0x080] = exp_palignr(s1, s2, 16, 2)
        data[0x080:0x0A0] = exp_palignr(s1, s2, 24, 2)
        data[0x0A0:0x0C0] = exp_palignr(s1, s2, 32, 2)
        data[0x0C0:0x0E0] = exp_palignr(s1[:16], s2[:16], 24, 1) + b"\x00" * 16
        data[0x0E0:0x100] = b"\xEE" * 32

        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFE\x6F\x09")  # vmovdqu ymm1, [s1]
            a.lea_reg_rva(RCX, 0x3020)
            a.emit(b"\xC5\xFE\x6F\x11")  # vmovdqu ymm2, [s2]
            for imm, exp_off, code in ((0, 0x3040, 0xC0000201), (16, 0x3060, 0xC0000202),
                                       (24, 0x3080, 0xC0000203), (32, 0x30A0, 0xC0000204)):
                a.emit(bytes([0xC4, 0xE3, 0x75, 0x0F, 0xC2, imm]))  # vpalignr ymm0, ymm1, ymm2, imm
                a.lea_reg_rva(RDX, 0x3200)
                a.emit(b"\xC5\xFE\x7F\x02")
                _emit_memcmp32_fail(a, 0x3200, exp_off, code, "fail")
            # XMM vpalignr imm=24 must zero upper 128 bits of YMM0
            a.lea_reg_rva(RCX, 0x30E0)
            a.emit(b"\xC5\xFE\x6F\x01")  # poison ymm0
            a.emit(b"\xC4\xE3\x71\x0F\xC2\x18")  # vpalignr xmm0, xmm1, xmm2, 24
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x30C0, 0xC0000205, "fail")
            a.xor_reg_reg(RAX)
            a.label("fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys([], build, bytes(data)), name="t02_vpalignr.sys")

    def test_03_vpunpck_order_and_vex128_avx_ops(self) -> None:
        s1 = bytes(range(0x01, 0x21))
        s2 = bytes(range(0xA1, 0xC1))
        def unpck_b(hi: int) -> bytes:
            out = bytearray()
            for h in range(2):
                for i in range(8):
                    out.append(s1[h * 16 + hi * 8 + i])
                    out.append(s2[h * 16 + hi * 8 + i])
            return bytes(out)
        def unpck_w(hi: int) -> bytes:
            out = bytearray()
            for h in range(2):
                for i in range(4):
                    out += s1[h * 16 + hi * 8 + i * 2 : h * 16 + hi * 8 + i * 2 + 2]
                    out += s2[h * 16 + hi * 8 + i * 2 : h * 16 + hi * 8 + i * 2 + 2]
            return bytes(out)

        data = bytearray(0x600)
        data[0x000:0x020] = s1
        data[0x020:0x040] = s2
        data[0x040:0x060] = unpck_b(0)
        data[0x060:0x080] = unpck_b(1)
        data[0x080:0x0A0] = unpck_w(0)
        data[0x0A0:0x0C0] = unpck_w(1)
        # VEX-128 vpmovmskb test: low lane has 0x80 at indices 0,15; upper lane all 0x80
        data[0x0C0:0x0E0] = bytes([0x80] + [0] * 14 + [0x80] + [0x80] * 16)

        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFE\x6F\x09")  # vmovdqu ymm1, [s1]
            a.lea_reg_rva(RCX, 0x3020)
            a.emit(b"\xC5\xFE\x6F\x11")  # vmovdqu ymm2, [s2]
            for op, exp_off, code in (
                (b"\xC5\xF5\x60\xC2", 0x3040, 0xC0000301),  # vpunpcklbw ymm0,ymm1,ymm2
                (b"\xC5\xF5\x68\xC2", 0x3060, 0xC0000302),  # vpunpckhbw ymm0,ymm1,ymm2
                (b"\xC5\xF5\x61\xC2", 0x3080, 0xC0000303),  # vpunpcklwd ymm0,ymm1,ymm2
                (b"\xC5\xF5\x69\xC2", 0x30A0, 0xC0000304),  # vpunpckhwd ymm0,ymm1,ymm2
            ):
                a.emit(op)
                a.lea_reg_rva(RDX, 0x3200)
                a.emit(b"\xC5\xFE\x7F\x02")
                _emit_memcmp32_fail(a, 0x3200, exp_off, code, "fail")

            # VEX-128 vpmovmskb eax, xmm3 must produce 0x8001 (NOT 0xFFFF8001)
            a.lea_reg_rva(RCX, 0x30C0)
            a.emit(b"\xC5\xFE\x6F\x19")  # vmovdqu ymm3, [0x30C0]
            a.emit(b"\xC5\xF9\xD7\xC3")  # vpmovmskb eax, xmm3
            a.cmp_eax_imm32(0x8001)
            a.jz("mskb_ok")
            a.mov_reg_imm64(RAX, 0xC0000305)
            a.jmp_label("fail")
            a.label("mskb_ok")

            # VEX-128 vmovdqu xmm0, [0x3000] must zero YMM0[255:128]
            a.lea_reg_rva(RCX, 0x30C0)
            a.emit(b"\xC5\xFE\x6F\x01")  # poison ymm0
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFA\x6F\x01")  # vmovdqu xmm0, [rcx]
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp16_fail(a, 0x3200, 0x3000, 0xC0000306, "fail")
            _emit_memcmp16_fail(a, 0x3210, 0x3100, 0xC0000307, "fail")

            a.xor_reg_reg(RAX)
            a.label("fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys([], build, bytes(data)), name="t03_vpunpck.sys")

    def test_04_avx_shift_counts_vpsrad_vextract_vpermq_vzero(self) -> None:
        data = bytearray(0x600)
        # Signed negative dwords + positive dwords
        data[0x000:0x020] = struct.pack("<8i", -16, -1, 0x12345678, 0, -256, 7, -3, 100)
        data[0x020:0x030] = struct.pack("<QQ", 256, 0)  # shift count 256 (wraps to 0 if truncated to u8!)
        data[0x040:0x060] = struct.pack("<8i", -1, -1, 0, 0, -1, 0, -1, 0)  # vpsrad by 256
        data[0x060:0x080] = b"\x00" * 32
        data[0x080:0x0A0] = struct.pack("<4Q", 0x11, 0x22, 0x33, 0x44)
        data[0x0A0:0x0C0] = struct.pack("<4Q", 0x44, 0x33, 0x22, 0x11)  # imm 0x1B = 00_01_10_11 -> [3,2,1,0]
        data[0x0C0:0x0E0] = struct.pack("<8i", -4, -1, 0x048D159E, 0, -64, 1, -1, 25)  # vpsrad imm=2

        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFE\x6F\x09")  # vmovdqu ymm1, [vals]
            a.lea_reg_rva(RCX, 0x3020)
            a.emit(b"\xC5\xFA\x6F\x11")  # vmovdqu xmm2, [256]

            # VPSRLD ymm0, ymm1, xmm2 (count=256 -> all 0)
            a.emit(b"\xC5\xF5\xD2\xC2")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x3060, 0xC0000401, "fail")

            # VPSLLQ ymm0, ymm1, [256] (count=256 -> all 0)
            a.lea_reg_rva(RCX, 0x3020)
            a.emit(b"\xC5\xF5\xF3\x01")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x3060, 0xC0000402, "fail")

            # VPSRAD ymm0, ymm1, xmm2 (count=256 -> clamped to 31)
            a.emit(b"\xC5\xF5\xE2\xC2")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x3040, 0xC0000403, "fail")

            # VPSRAD ymm0, ymm1, 2
            a.emit(b"\xC5\xFD\x72\xE1\x02")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x30C0, 0xC0000404, "fail")

            # VPERMQ ymm0, [0x3080], 0x1B (m256 memory source!)
            a.lea_reg_rva(RCX, 0x3080)
            a.emit(b"\xC4\xE3\xFD\x00\x01\x1B")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp32_fail(a, 0x3200, 0x30A0, 0xC0000405, "fail")

            # VEXTRACTI128 xmm0, ymm0, 1 -> upper lane of YMM0 must be zeroed!
            a.emit(b"\xC4\xE3\x7D\x39\xC0\x01")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x02")
            _emit_memcmp16_fail(a, 0x3200, 0x30B0, 0xC0000406, "fail")
            _emit_memcmp16_fail(a, 0x3210, 0x3060, 0xC0000407, "fail")

            # VZEROUPPER: preserves YMM1[127:0], zeroes YMM1[255:128]
            a.emit(b"\xC5\xF8\x77")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x0A")
            _emit_memcmp16_fail(a, 0x3200, 0x3000, 0xC0000408, "fail")
            _emit_memcmp16_fail(a, 0x3210, 0x3060, 0xC0000409, "fail")

            # VZEROALL: zeroes entire YMM1
            a.emit(b"\xC5\xFC\x77")
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x0A")
            _emit_memcmp32_fail(a, 0x3200, 0x3060, 0xC000040A, "fail")

            a.xor_reg_reg(RAX)
            a.label("fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys([], build, bytes(data)), name="t04_avx_ext.sys")

    def test_05_vpinsr_zero_upper_vs_legacy_pinsr_and_high_byte_reg(self) -> None:
        def crc32c_byte(crc: int, b: int) -> int:
            crc ^= b
            for _ in range(8):
                crc = ((crc >> 1) ^ 0x82F63B78) if (crc & 1) else (crc >> 1)
            return crc & 0xFFFFFFFF

        exp_crc = crc32c_byte(crc32c_byte(0, 0x5A), 0xC3)
        data = bytearray(0x400)
        data[0x000:0x020] = b"\x00" * 16 + b"\x77" * 16
        data[0x020:0x040] = bytes([0x5A]) + b"\x00" * 15 + b"\x77" * 16  # legacy PINSRB preserves upper
        data[0x040:0x060] = bytes([0x5A, 0xC3]) + b"\x00" * 14 + b"\x00" * 16  # VPINSRB zeroes upper

        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC5\xFE\x6F\x09")  # vmovdqu ymm1, [0x3000]
            a.mov_reg_imm64(RAX, 0x5A)
            a.emit(b"\x66\x0F\x3A\x20\xC8\x00")  # pinsrb xmm1, eax, 0 (legacy SSE preserves upper)
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x0A")
            _emit_memcmp32_fail(a, 0x3200, 0x3020, 0xC0000501, "fail")

            a.mov_reg_imm64(RCX, 0xC3)
            a.emit(b"\xC4\xE3\x71\x20\xD1\x01")  # vpinsrb xmm2, xmm1, ecx, 1 (VEX-128 zeroes upper)
            a.lea_reg_rva(RDX, 0x3200)
            a.emit(b"\xC5\xFE\x7F\x12")
            _emit_memcmp32_fail(a, 0x3200, 0x3040, 0xC0000502, "fail")

            # High-byte GPR operand decoding in ReadGprOperand (AH / CH via CRC32 r32, r8h)
            a.mov_reg_imm64(RAX, 0x5A00)  # AH = 0x5A
            a.mov_reg_imm64(RCX, 0xC300)  # CH = 0xC3
            a.xor_reg_reg(RDX)
            a.emit(b"\xF2\x0F\x38\xF0\xD4")  # crc32 edx, ah (wait: edx=0 ^ 0x5A)
            a.emit(b"\xF2\x0F\x38\xF0\xD5")  # crc32 edx, ch
            a.emit(b"\x89\xD0")              # mov eax, edx
            a.cmp_eax_imm32(exp_crc)
            a.jz("crc_ok")
            a.mov_reg_imm64(RAX, 0xC0000503)
            a.jmp_label("fail")
            a.label("crc_ok")

            a.xor_reg_reg(RAX)
            a.label("fail")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys([], build, bytes(data)), name="t05_vpinsr_hibyte.sys")

    def test_06_msr_feature_control_lock_and_cpl0_cr8(self) -> None:
        imports = ["__C_specific_handler"]
        def build(a: Asm64, _iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x28)
            # 1) RDMSR 0x3A returns locked value (bit 0 == 1)
            a.mov_reg_imm64(RCX, 0x3A)
            a.emit(b"\x0F\x32")  # rdmsr
            a.emit(b"\xA8\x01")  # test al, 1
            a.jnz("msr_locked_ok")
            a.mov_reg_imm64(RAX, 0xC0000601)
            a.jmp_label("epilog")
            a.label("msr_locked_ok")

            # 2) WRMSR 0x3A must raise #GP -> STATUS_PRIVILEGED_INSTRUCTION
            a.label("try_start")
            a.mov_reg_imm64(RCX, 0x3A)
            a.mov_reg_imm64(RAX, 0x5)
            a.xor_reg_reg(RDX)
            a.emit(b"\x0F\x30")  # wrmsr -> must fault!
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000602)
            a.jmp_label("epilog")

            a.label("handler")
            # CPL=0 MOV CR8 works cleanly
            a.mov_reg_imm64(RAX, 0x0)
            a.emit(b"\x44\x0F\x22\xC0")  # mov cr8, rax
            a.emit(b"\x44\x0F\x20\xC0")  # mov rax, cr8
            a.test_rax_rax()
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000603)
            a.jmp_label("epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")
            return 0x1000

        self._run_ok(
            _build_seh_driver(imports, build, scope_specs=[("try_start", "try_end", "handler")]),
            name="t06_msr_lock.sys",
        )

    def test_07_vmovdqu_and_unaligned_movdqu_selfref_writethrough(self) -> None:
        imports = ["ExAllocatePoolWithTag", "MmGetPhysicalAddress", "MmPteBase"]
        data = bytearray(0x200)
        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x28)
            # Allocate 2 contiguous pages (0x2000) in nonpaged pool
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 0x45545056)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)  # page0 = RBX, page1 = RBX + 0x1000
            a.mov_reg_imm64(RCX, 0x11111111AAAAAAAA)
            a.emit(b"\x48\x89\x0B")  # [page0] = 0x1111...
            a.mov_reg_imm64(RCX, 0x22222222BBBBBBBB)
            a.emit(b"\x48\x89\x8B\x00\x10\x00\x00")  # [page1] = 0x2222...

            # Compute PTE VA for page0: MmPteBase + ((page0 >> 9) & 0x7FFFFFFFF8)
            a.mov_reg_reg(R12, RBX)
            a.emit(b"\x49\xC1\xEC\x09")
            a.mov_reg_imm64(RCX, 0x0000007FFFFFFFF8)
            a.emit(b"\x49\x21\xCC")
            a.mov_rax_rva64(iat["MmPteBase"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x49\x01\xC4")  # R12 = &PTE[page0]

            # Read 32 bytes (4 PTEs) via VMOVDQU, swap PTE0 & PTE1, write back via VMOVDQU (32B self-ref store!)
            a.emit(b"\xC4\xC1\x7E\x6F\x04\x24")  # vmovdqu ymm0, [r12]
            a.lea_reg_rva(RDX, 0x3040)
            a.emit(b"\xC5\xFE\x7F\x02")  # vmovdqu [0x3040], ymm0
            a.emit(b"\x48\x8B\x02")          # rax = pte0
            a.emit(b"\x48\x8B\x4A\x08")      # rcx = pte1
            a.emit(b"\x48\x89\x0A")          # mov [rdx], rcx (pte1)
            a.emit(b"\x48\x89\x42\x08")      # mov [rdx+8], rax (pte0)
            a.emit(b"\xC5\xFE\x6F\x02")      # vmovdqu ymm0, [0x3040]
            a.emit(b"\xC4\xC1\x7E\x7F\x04\x24")  # vmovdqu [r12], ymm0  (writes 32 bytes!)

            # Reading [page0] must now return page1's magic (0x22222222BBBBBBBB)!
            a.emit(b"\x48\x8B\x03")
            a.mov_reg_imm64(RCX, 0x22222222BBBBBBBB)
            a.cmp_rax_reg(RCX)
            a.jz("swap_ok")
            a.mov_reg_imm64(RAX, 0xC0000701)
            a.jmp_label("epilog")
            a.label("swap_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(data)), name="t07_vmovdqu_pte.sys")


if __name__ == "__main__":
    unittest.main()
