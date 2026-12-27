#!/usr/bin/env python3
"""Integration tests for RTL RB-trees, dynamic hash tables, version verify, CRC32/CRT, and feature usage."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, RDI, RSI, R8, R9, R10, R12, R13, R14, R15, Asm64, KevlarTestBase
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, RDI, RSI, R8, R9, R10, R12, R13, R14, R15, Asm64, KevlarTestBase  # type: ignore[no-redef]

TEXT_RVA, TEXT_SIZE = 0x1000, 0x4000
RDATA_RVA, RDATA_SIZE = 0x5000, 0x2000
DATA_RVA, DATA_SIZE = 0x7000, 0x4000
IMG_SIZE = 0xB000


def build_sys(imports: list[str], code_builder, data_blob: bytes = b"") -> bytes:
    """Build a minimal PE32+ x64 .sys importing from ntoskrnl.exe."""
    dll_imports = [("ntoskrnl.exe", imports)]
    rdata = bytearray(RDATA_SIZE)
    desc_end = (len(dll_imports) + 1) * 20
    cur_tbl = (desc_end + 15) & ~15
    total_slots = sum(len(fns) + 1 for _, fns in dll_imports)
    ilt_base = cur_tbl
    iat_base = ilt_base + total_slots * 8
    str_off = iat_base + total_slots * 8
    iat_rvas: dict[str, int] = {}

    cur_slot = 0
    for d_idx, (dll_name, fns) in enumerate(dll_imports):
        dll_bytes = dll_name.encode("ascii") + b"\x00"
        dll_rva = RDATA_RVA + str_off
        rdata[str_off : str_off + len(dll_bytes)] = dll_bytes
        str_off += (len(dll_bytes) + 1) & ~1
        this_ilt_off, this_iat_off = ilt_base + cur_slot * 8, iat_base + cur_slot * 8
        for fn in fns:
            fn_bytes = fn.encode("ascii") + b"\x00"
            struct.pack_into("<H", rdata, str_off, 0)
            rdata[str_off + 2 : str_off + 2 + len(fn_bytes)] = fn_bytes
            hint_rva = RDATA_RVA + str_off
            struct.pack_into("<Q", rdata, ilt_base + cur_slot * 8, hint_rva)
            struct.pack_into("<Q", rdata, iat_base + cur_slot * 8, hint_rva)
            iat_rvas[fn] = RDATA_RVA + iat_base + cur_slot * 8
            str_off += (2 + len(fn_bytes) + 1) & ~1
            cur_slot += 1
        cur_slot += 1
        struct.pack_into("<IIIII", rdata, d_idx * 20, RDATA_RVA + this_ilt_off, 0, 0, dll_rva, RDATA_RVA + this_iat_off)

    assert str_off <= RDATA_SIZE, f".rdata overflow: {str_off:#x}"
    asm = Asm64(base_rva=TEXT_RVA)
    entry_rva = code_builder(asm, iat_rvas) or TEXT_RVA
    text_bytes = asm.finalize()
    assert len(text_bytes) <= TEXT_SIZE, f".text overflow: {len(text_bytes):#x}"
    assert len(data_blob) <= DATA_SIZE, f".data overflow: {len(data_blob):#x}"

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)
    opt = 0x98
    struct.pack_into("<HBBIIIII", hdr, opt, 0x020B, 14, 0, TEXT_SIZE, RDATA_SIZE + DATA_SIZE, 0, entry_rva, TEXT_RVA)
    struct.pack_into("<QIIHHHHHHIIIIHHQQQQII", hdr, opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, IMG_SIZE, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16)
    struct.pack_into("<II", hdr, opt + 112 + 8, RDATA_RVA, desc_end)
    struct.pack_into("<II", hdr, opt + 112 + 96, RDATA_RVA + iat_base, total_slots * 8)
    secs = [
        (b".text\x00\x00\x00", TEXT_SIZE, TEXT_RVA, TEXT_SIZE, 0x0400, 0x60000020),
        (b".rdata\x00\x00", RDATA_SIZE, RDATA_RVA, RDATA_SIZE, 0x0400 + TEXT_SIZE, 0x40000040),
        (b".data\x00\x00\x00", DATA_SIZE, DATA_RVA, DATA_SIZE, 0x0400 + TEXT_SIZE + RDATA_SIZE, 0xC0000040),
    ]
    for idx, (name, vs, rva, rs, rp, ch) in enumerate(secs):
        off = opt + 0xF0 + idx * 40
        hdr[off : off + 8] = name
        struct.pack_into("<IIIIIIHHI", hdr, off + 8, vs, rva, rs, rp, 0, 0, 0, 0, ch)
    return bytes(hdr) + text_bytes.ljust(TEXT_SIZE, b"\xCC") + bytes(rdata) + data_blob.ljust(DATA_SIZE, b"\x00")


def _expect_eax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_eq_eax_{fail_code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _expect_rax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_eq_rax_{fail_code}_{len(a.buf)}"
    a.mov_reg_imm64(R10, expected)
    a.cmp_rax_reg(R10)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _load_reg_mem64(a: Asm64, dst: int, base: int, disp: int = 0) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0)
    d, b = dst & 7, base & 7
    if disp == 0 and b != 5:
        a.emit(bytes([rex, 0x8B, (d << 3) | b]) + (b"\x24" if b == 4 else b""))
    else:
        a.emit(bytes([rex, 0x8B, 0x40 | (d << 3) | b]) + (b"\x24" if b == 4 else b"") + bytes([disp & 0xFF]))


def _load_reg_mem32(a: Asm64, dst: int, base: int, disp: int = 0) -> None:
    rex = (0x40 | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0))
    d, b = dst & 7, base & 7
    prefix = bytes([rex]) if rex != 0x40 else b""
    if disp == 0 and b != 5:
        a.emit(prefix + bytes([0x8B, (d << 3) | b]) + (b"\x24" if b == 4 else b""))
    else:
        a.emit(prefix + bytes([0x8B, 0x40 | (d << 3) | b]) + (b"\x24" if b == 4 else b"") + bytes([disp & 0xFF]))


def _store_mem64_reg(a: Asm64, base: int, disp: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if base >= 8 else 0)
    s, b = src & 7, base & 7
    if disp == 0 and b != 5:
        a.emit(bytes([rex, 0x89, (s << 3) | b]) + (b"\x24" if b == 4 else b""))
    else:
        a.emit(bytes([rex, 0x89, 0x40 | (s << 3) | b]) + (b"\x24" if b == 4 else b"") + bytes([disp & 0xFF]))


def _store_mem32_imm(a: Asm64, rva: int, val: int) -> None:
    disp = rva - (a.rva + 10)
    a.emit(b"\xC7\x05" + struct.pack("<i", disp) + struct.pack("<I", val & 0xFFFFFFFF))


def _store_mem64_imm_via(a: Asm64, rva: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rva64_rax(rva)


def _emit_call_label(a: Asm64, name: str) -> None:
    a.emit(b"\xE8")
    a._fixups.append((len(a.buf), name, "rel32"))
    a.emit(b"\x00\x00\x00\x00")


def _emit_add_reg_imm(a: Asm64, reg: int, imm: int) -> None:
    rex = 0x48 | (0x01 if reg >= 8 else 0)
    a.emit(bytes([rex, 0x83, 0xC0 | (reg & 7), imm & 0xFF]))


def _emit_sub_reg_reg(a: Asm64, dst: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if dst >= 8 else 0)
    a.emit(bytes([rex, 0x29, 0xC0 | ((src & 7) << 3) | (dst & 7)]))


def _emit_xor_reg_reg2(a: Asm64, dst: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if dst >= 8 else 0)
    a.emit(bytes([rex, 0x31, 0xC0 | ((src & 7) << 3) | (dst & 7)]))


def _emit_and_reg_imm32(a: Asm64, reg: int, imm: int) -> None:
    rex = 0x48 | (0x01 if reg >= 8 else 0)
    if imm < 0x80:
        a.emit(bytes([rex, 0x83, 0xE0 | (reg & 7), imm & 0xFF]))
    else:
        a.emit(bytes([rex, 0x81, 0xE0 | (reg & 7)]) + struct.pack("<I", imm & 0xFFFFFFFF))


def _emit_cmp_reg_reg(a: Asm64, r1: int, r2: int) -> None:
    rex = 0x48 | (0x04 if r2 >= 8 else 0) | (0x01 if r1 >= 8 else 0)
    a.emit(bytes([rex, 0x39, 0xC0 | ((r2 & 7) << 3) | (r1 & 7)]))


def _emit_cmp_reg32_reg32(a: Asm64, r1: int, r2: int) -> None:
    rex = 0x40 | (0x04 if r2 >= 8 else 0) | (0x01 if r1 >= 8 else 0)
    prefix = bytes([rex]) if rex != 0x40 else b""
    a.emit(prefix + bytes([0x39, 0xC0 | ((r2 & 7) << 3) | (r1 & 7)]))


def _emit_test_reg_reg(a: Asm64, r1: int, r2: int) -> None:
    rex = 0x48 | (0x04 if r2 >= 8 else 0) | (0x01 if r1 >= 8 else 0)
    a.emit(bytes([rex, 0x85, 0xC0 | ((r2 & 7) << 3) | (r1 & 7)]))


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRtlStructsAndCrt(KevlarTestBase):
    def _assert_clean_pass(self, cp, summary: dict) -> None:
        self.assertEqual(
            int(summary["driver_entry_status"], 16), 0,
            json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:],
        )
        tail = cp.stdout.lower().split("starting emulation")[-1]
        self.assertNotIn("not found", tail)

    def _run_sys(self, sys_bytes: bytes, driver_name: str) -> None:
        with tempfile.TemporaryDirectory(prefix="kevlar_rtl6_") as td:
            cp, summary = self.run_kevlar(Path(td), sys_bytes, driver_name=driver_name)
            self._assert_clean_pass(cp, summary)

    def test_rbtree_plain_and_encoded_full_invariants(self) -> None:
        """Insert 16 nodes (triggering LL/RR/LR/RL + red-uncle) and delete all, checking full RB invariants."""
        imports = ["RtlRbInsertNodeEx", "RtlRbRemoveNode"]
        keys = [50, 25, 75, 10, 30, 60, 80, 5, 15, 27, 35, 55, 65, 78, 90, 28]
        # Delete: min(5), root/succ-parent check, deep successor, internal black, leaf, then remaining
        del_order = [5, 50, 25, 75, 10, 30, 60, 80, 15, 27, 35, 55, 65, 78, 90, 28]
        node_stride = 0x20
        data = bytearray(DATA_SIZE)
        # Tree at +0x000 (plain), +0x010 (encoded)
        # Nodes for plain at +0x100, for encoded at +0x400
        for idx, k in enumerate(keys):
            struct.pack_into("<I", data, 0x100 + idx * node_stride + 0x18, k)
            struct.pack_into("<I", data, 0x400 + idx * node_stride + 0x18, k)
        # Encode flag on tree 2: Root=0, Min=1
        struct.pack_into("<QQ", data, 0x010, 0, 1)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # Helper: decode_ptr(owner=RCX, raw=RDX, encoded=R8) -> RAX
            a.label("decode_ptr")
            a.mov_reg_reg(RAX, RDX)
            a.test_rax_rax(); a.jz("dec_done")
            _emit_test_reg_reg(a, R8, R8); a.jz("dec_done")
            a.emit(b"\x48\x31\xC8")  # xor rax, rcx
            a.label("dec_done"); a.ret()

            # Helper: bst_insert(tree=RCX, node=RDX, encoded=R8)
            a.label("bst_insert")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.push_reg(RBX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(R12, RCX)  # tree
            a.mov_reg_reg(R13, RDX)  # new node
            a.mov_reg_reg(R14, R8)   # encoded
            _load_reg_mem64(a, RDX, R12, 0)  # raw root
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            a.test_rax_rax(); a.jnz("ins_walk")
            # empty tree
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.mov_reg_reg(R9, R13)
            a.call_iat(iat["RtlRbInsertNodeEx"]); a.jmp_label("ins_ret")

            a.label("ins_walk")
            a.mov_reg_reg(R15, RAX)  # cur = root
            _load_reg_mem32(a, RBX, R13, 0x18)  # new key
            a.label("ins_loop")
            _load_reg_mem32(a, R10, R15, 0x18)  # cur key
            _emit_cmp_reg32_reg32(a, RBX, R10)
            a.jb("ins_go_left")
            # go right
            _load_reg_mem64(a, RDX, R15, 8)
            a.mov_reg_reg(RCX, R15); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            a.test_rax_rax(); a.jz("ins_attach_right")
            a.mov_reg_reg(R15, RAX); a.jmp_label("ins_loop")
            a.label("ins_attach_right")
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(RDX, R15); a.mov_reg_imm64(R8, 1); a.mov_reg_reg(R9, R13)
            a.call_iat(iat["RtlRbInsertNodeEx"]); a.jmp_label("ins_ret")

            a.label("ins_go_left")
            _load_reg_mem64(a, RDX, R15, 0)
            a.mov_reg_reg(RCX, R15); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            a.test_rax_rax(); a.jz("ins_attach_left")
            a.mov_reg_reg(R15, RAX); a.jmp_label("ins_loop")
            a.label("ins_attach_left")
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(RDX, R15); a.xor_reg_reg(R8); a.mov_reg_reg(R9, R13)
            a.call_iat(iat["RtlRbInsertNodeEx"])

            a.label("ins_ret")
            a.add_rsp(0x28); a.pop_reg(RBX); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12)
            a.ret()

            # Recursive invariant checker: check_node(node=RCX, expected_parent=RDX, encoded=R8) -> RAX = black_height or -1
            a.label("check_node")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.push_reg(RBX)
            a.sub_rsp(0x28)
            _emit_test_reg_reg(a, RCX, RCX); a.jnz("cn_nonnull")
            a.mov_reg_imm64(RAX, 1); a.jmp_label("cn_ret")  # NULL leaf = black height 1
            a.label("cn_nonnull")
            a.mov_reg_reg(R12, RCX)  # node
            a.mov_reg_reg(R13, RDX)  # expected parent
            a.mov_reg_reg(R14, R8)   # encoded
            # check parent pointer matches
            _load_reg_mem64(a, RDX, R12, 0x10)
            a.mov_reg_reg(R15, RDX)
            _emit_and_reg_imm32(a, R15, 1)  # R15 = is_red (0 or 1)
            a.emit(b"\x48\x83\xE2\xFC")     # and rdx, ~3
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            _emit_cmp_reg_reg(a, RAX, R13); a.jnz("cn_fail")
            # if red, parent must not be red
            _emit_test_reg_reg(a, R15, R15); a.jz("cn_color_ok")
            _emit_test_reg_reg(a, R13, R13); a.jz("cn_fail")  # red root forbidden
            _load_reg_mem64(a, RAX, R13, 0x10)
            a.emit(b"\xA8\x01"); a.jnz("cn_fail")  # double red!
            a.label("cn_color_ok")
            # check left child
            _load_reg_mem64(a, RDX, R12, 0)
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            a.mov_reg_reg(RCX, RAX); a.mov_reg_reg(RDX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "check_node")
            a.test_rax_rax(); a.jz("cn_fail")
            a.mov_reg_reg(RBX, RAX)  # left BH
            # check right child
            _load_reg_mem64(a, RDX, R12, 8)
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "decode_ptr")
            a.mov_reg_reg(RCX, RAX); a.mov_reg_reg(RDX, R12); a.mov_reg_reg(R8, R14)
            _emit_call_label(a, "check_node")
            a.test_rax_rax(); a.jz("cn_fail")
            _emit_cmp_reg_reg(a, RAX, RBX); a.jnz("cn_fail")  # unequal black height!
            _emit_test_reg_reg(a, R15, R15); a.jnz("cn_ret")  # red node adds 0
            _emit_add_reg_imm(a, RAX, 1)                      # black node adds 1
            a.jmp_label("cn_ret")
            a.label("cn_fail")
            a.xor_reg_reg(RAX)
            a.label("cn_ret")
            a.add_rsp(0x28); a.pop_reg(RBX); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12)
            a.ret()

            # verify_tree(tree=RCX, encoded=RDX) -> RAX = 0 ok, nonzero fail
            a.label("verify_tree")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.sub_rsp(0x20)
            a.mov_reg_reg(R12, RCX); a.mov_reg_reg(R13, RDX)
            _load_reg_mem64(a, RDX, R12, 8)
            a.mov_reg_reg(R14, RDX); _emit_and_reg_imm32(a, R14, 1)
            _emit_cmp_reg_reg(a, R14, R13); a.jnz("vt_fail")  # Encoded bit preserved!
            _load_reg_mem64(a, RDX, R12, 0)
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R13)
            _emit_call_label(a, "decode_ptr")
            a.test_rax_rax(); a.jnz("vt_nonempty")
            _load_reg_mem64(a, RDX, R12, 8)
            a.emit(b"\x48\x83\xE2\xFE")  # min pointer must be 0 when empty
            a.jnz("vt_fail")
            a.xor_reg_reg(RAX); a.jmp_label("vt_ret")
            a.label("vt_nonempty")
            a.mov_reg_reg(R14, RAX)  # root
            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.mov_reg_reg(R8, R13)
            _emit_call_label(a, "check_node")
            a.test_rax_rax(); a.jz("vt_fail")
            # Walk leftmost from root and verify == decoded Min
            a.mov_reg_reg(RCX, R14)
            a.label("vt_min_loop")
            a.mov_reg_reg(R14, RCX)
            _load_reg_mem64(a, RDX, R14, 0)
            a.mov_reg_reg(R8, R13)
            _emit_call_label(a, "decode_ptr")
            a.mov_reg_reg(RCX, RAX)
            a.test_rax_rax(); a.jnz("vt_min_loop")
            _load_reg_mem64(a, RDX, R12, 8)
            a.emit(b"\x48\x83\xE2\xFE")
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(R8, R13)
            _emit_call_label(a, "decode_ptr")
            _emit_cmp_reg_reg(a, RAX, R14); a.jnz("vt_fail")
            a.xor_reg_reg(RAX); a.jmp_label("vt_ret")
            a.label("vt_fail")
            a.mov_reg_imm64(RAX, 1)
            a.label("vt_ret")
            a.add_rsp(0x20); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()

            # DriverEntry
            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x38)

            for encoded, tree_off, nodes_off, base_err in ((0, 0x000, 0x100, 0x100), (1, 0x010, 0x400, 0x200)):
                for i in range(len(keys)):
                    a.lea_reg_rva(RCX, DATA_RVA + tree_off)
                    a.lea_reg_rva(RDX, DATA_RVA + nodes_off + i * node_stride)
                    a.mov_reg_imm64(R8, encoded)
                    _emit_call_label(a, "bst_insert")
                    a.lea_reg_rva(RCX, DATA_RVA + tree_off)
                    a.mov_reg_imm64(RDX, encoded)
                    _emit_call_label(a, "verify_tree")
                    a.fail_if_nonzero_eax(base_err + i, "epilog")

                for j, dk in enumerate(del_order):
                    idx = keys.index(dk)
                    a.lea_reg_rva(RCX, DATA_RVA + tree_off)
                    a.lea_reg_rva(RDX, DATA_RVA + nodes_off + idx * node_stride)
                    a.call_iat(iat["RtlRbRemoveNode"])
                    # Removed node links must be cleared to 0
                    a.lea_reg_rva(R12, DATA_RVA + nodes_off + idx * node_stride)
                    _load_reg_mem64(a, RAX, R12, 0); a.fail_if_nonzero_eax(base_err + 0x40 + j, "epilog")
                    _load_reg_mem64(a, RAX, R12, 8); a.fail_if_nonzero_eax(base_err + 0x50 + j, "epilog")
                    _load_reg_mem64(a, RAX, R12, 0x10); a.fail_if_nonzero_eax(base_err + 0x60 + j, "epilog")
                    a.lea_reg_rva(RCX, DATA_RVA + tree_off)
                    a.mov_reg_imm64(RDX, encoded)
                    _emit_call_label(a, "verify_tree")
                    a.fail_if_nonzero_eax(base_err + 0x70 + j, "epilog")

                # Empty tree final check: Root==0, Min==(encoded?1:0)
                a.mov_rax_rva64(DATA_RVA + tree_off)
                _expect_rax(a, 0, 0xC0000D00 + encoded, "epilog")
                a.mov_rax_rva64(DATA_RVA + tree_off + 8)
                _expect_rax(a, encoded, 0xC0000D10 + encoded, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry

        image = build_sys(imports, build, bytes(data))
        self._run_sys(image, "rb_tree_test.sys")

    def test_dynamic_hash_tables(self) -> None:
        """Test single-level (128), two-level (256), bad Flags, dupes, sig==0, mid-enum delete, cleanup."""
        imports = [
            "RtlCreateHashTable", "RtlCreateHashTableEx", "RtlDeleteHashTable",
            "RtlInsertEntryHashTable", "RtlRemoveEntryHashTable",
            "RtlLookupEntryHashTable", "RtlGetNextEntryHashTable",
            "RtlInitEnumerationHashTable", "RtlEnumerateEntryHashTable", "RtlEndEnumerationHashTable",
        ]
        # +0x000: PRTL_DYNAMIC_HASH_TABLE ht1 (0 for auto-alloc)
        # +0x008: PRTL_DYNAMIC_HASH_TABLE ht2 (0 for auto-alloc)
        # +0x010: PRTL_DYNAMIC_HASH_TABLE ht_bad (0)
        # +0x100..+0x200: 6 entries (0x18 each)
        # +0x300: Context (0x18)
        # +0x340: Enumerator (0x28)
        data = bytearray(DATA_SIZE)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.sub_rsp(0x38)

            # Bad Flags must fail
            a.lea_reg_rva(RCX, DATA_RVA + 0x010)
            a.mov_reg_imm64(RDX, 256); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["RtlCreateHashTableEx"])
            _expect_eax(a, 0, 0xC0000D01, "epilog")

            # RtlCreateHashTable (128 buckets)
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlCreateHashTable"])
            _expect_eax(a, 1, 0xC0000D02, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x000); a.mov_reg_reg(R12, RAX)
            _load_reg_mem32(a, RAX, R12, 8)  # TableSize == 128
            _expect_eax(a, 128, 0xC0000D03, "epilog")

            # Insert e0(sig=0x111), e1(sig=0x111 dup), e2(sig=0), e3(sig=0x222)
            for idx, sig in ((0, 0x111), (1, 0x111), (2, 0), (3, 0x222)):
                a.mov_reg_reg(RCX, R12)
                a.lea_reg_rva(RDX, DATA_RVA + 0x100 + idx * 0x18)
                a.mov_reg_imm64(R8, sig); a.xor_reg_reg(R9)
                a.call_iat(iat["RtlInsertEntryHashTable"])
                _expect_eax(a, 1, 0xC0000D10 + idx, "epilog")

            # Lookup dup sig=0x111 + GetNext
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 0x111); a.lea_reg_rva(R8, DATA_RVA + 0x300)
            a.call_iat(iat["RtlLookupEntryHashTable"])
            a.fail_if_zero(0x20, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x300)
            a.call_iat(iat["RtlGetNextEntryHashTable"])
            a.fail_if_zero(0x21, "epilog")
            _emit_cmp_reg_reg(a, RAX, R14); a.jz("fail_same_dupe")
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x300)
            a.call_iat(iat["RtlGetNextEntryHashTable"])
            _expect_rax(a, 0, 0xC0000D22, "epilog")

            # Lookup sig==0 must find e2
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupEntryHashTable"])
            a.lea_reg_rva(R10, DATA_RVA + 0x100 + 2 * 0x18)
            _emit_cmp_reg_reg(a, RAX, R10); a.jnz("fail_sig0")

            # InitEnumeration (must return TRUE) + enumerate all 4 while deleting every returned entry mid-loop!
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x340)
            a.call_iat(iat["RtlInitEnumerationHashTable"])
            _expect_eax(a, 1, 0xC0000D30, "epilog")
            a.xor_reg_reg(R15)  # visited count
            a.label("enum_loop")
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x340)
            a.call_iat(iat["RtlEnumerateEntryHashTable"])
            a.test_rax_rax(); a.jz("enum_done")
            _emit_add_reg_imm(a, R15, 1)
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(RDX, RAX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlRemoveEntryHashTable"])
            _expect_eax(a, 1, 0xC0000D31, "epilog")
            a.jmp_label("enum_loop")
            a.label("enum_done")
            a.mov_reg_reg(RAX, R15)
            _expect_rax(a, 4, 0xC0000D32, "epilog")
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x340)
            a.call_iat(iat["RtlEndEnumerationHashTable"])
            _load_reg_mem32(a, RAX, R12, 0x14)  # NumEntries == 0
            _expect_eax(a, 0, 0xC0000D33, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["RtlDeleteHashTable"])

            # Two-level table (256 buckets)
            a.lea_reg_rva(RCX, DATA_RVA + 0x008)
            a.mov_reg_imm64(RDX, 256); a.mov_reg_imm64(R8, 2); a.xor_reg_reg(R9)
            a.call_iat(iat["RtlCreateHashTableEx"])
            _expect_eax(a, 1, 0xC0000D40, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x008); a.mov_reg_reg(R13, RAX)
            _load_reg_mem32(a, RAX, R13, 8)
            _expect_eax(a, 256, 0xC0000D41, "epilog")
            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x100 + 4 * 0x18)
            a.mov_reg_imm64(R8, 0x3FF << 2); a.xor_reg_reg(R9)
            a.call_iat(iat["RtlInsertEntryHashTable"])
            _expect_eax(a, 1, 0xC0000D42, "epilog")
            a.mov_reg_reg(RCX, R13); a.mov_reg_imm64(RDX, 0x3FF << 2); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlLookupEntryHashTable"])
            a.lea_reg_rva(R10, DATA_RVA + 0x100 + 4 * 0x18)
            _emit_cmp_reg_reg(a, RAX, R10); a.jnz("fail_2lvl")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["RtlDeleteHashTable"])

            a.xor_reg_reg(RAX); a.jmp_label("epilog")
            a.label("fail_same_dupe"); a.mov_reg_imm64(RAX, 0xC0000D23); a.jmp_label("epilog")
            a.label("fail_sig0"); a.mov_reg_imm64(RAX, 0xC0000D24); a.jmp_label("epilog")
            a.label("fail_2lvl"); a.mov_reg_imm64(RAX, 0xC0000D43)
            a.label("epilog")
            a.add_rsp(0x38); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()

        image = build_sys(imports, build, bytes(data))
        self._run_sys(image, "hash_table_test.sys")

    def test_verify_version_info(self) -> None:
        """Test VerSetConditionMask and RtlVerifyVersionInfo across all comparison branches."""
        imports = ["VerSetConditionMask", "RtlVerifyVersionInfo"]
        data = bytearray(DATA_SIZE)
        # Helper to pack OSVERSIONINFOEXW (0x11C bytes) at offset
        def put_ver(off: int, maj: int, mn: int, build: int, suite: int = 0x0100, prod: int = 1) -> None:
            struct.pack_into("<IIIII", data, off, 0x11C, maj, mn, build, 2)
            struct.pack_into("<HHHBB", data, off + 0x114, 0, 0, suite, prod, 0)

        put_ver(0x000, 10, 0, 26100, 0x0100, 1)  # exact match
        put_ver(0x140, 6, 3, 0, 0x0100, 1)       # 6.3 short-circuit pass (actual 10.0 > 6.3)
        put_ver(0x280, 11, 0, 0, 0x0100, 1)      # 11.0 mismatch
        put_ver(0x3C0, 10, 0, 99999, 0x0100, 1)  # build mismatch
        put_ver(0x500, 10, 0, 0, 0x0101, 1)      # suite: AND fails, OR passes
        put_ver(0x640, 10, 0, 0, 0x0100, 3)      # product type mismatch (server=3 vs workstation=1)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x38)

            # Build mask for MAJOR | MINOR >=
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x02); a.mov_reg_imm64(R8, 3)
            a.call_iat(iat["VerSetConditionMask"])
            a.mov_reg_reg(RCX, RAX); a.mov_reg_imm64(RDX, 0x01); a.mov_reg_imm64(R8, 3)
            a.call_iat(iat["VerSetConditionMask"]); a.mov_reg_reg(R12, RAX)

            # >= 10.0 -> PASS
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.mov_reg_imm64(RDX, 0x03); a.mov_reg_reg(R8, R12)
            a.call_iat(iat["RtlVerifyVersionInfo"]); a.fail_if_nonzero_eax(1, "epilog")
            # >= 6.3 (short-circuit) -> PASS
            a.lea_reg_rva(RCX, DATA_RVA + 0x140); a.mov_reg_imm64(RDX, 0x03); a.mov_reg_reg(R8, R12)
            a.call_iat(iat["RtlVerifyVersionInfo"]); a.fail_if_nonzero_eax(2, "epilog")
            # >= 11.0 -> 0xC0000059
            a.lea_reg_rva(RCX, DATA_RVA + 0x280); a.mov_reg_imm64(RDX, 0x03); a.mov_reg_reg(R8, R12)
            a.call_iat(iat["RtlVerifyVersionInfo"]); _expect_eax(a, 0xC0000059, 0xC0000D03, "epilog")

            # BuildNumber >= 26100 pass, >= 99999 fail
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x04); a.mov_reg_imm64(R8, 3)
            a.call_iat(iat["VerSetConditionMask"]); a.mov_reg_reg(R13, RAX)
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.mov_reg_imm64(RDX, 0x04); a.mov_reg_reg(R8, R13)
            a.call_iat(iat["RtlVerifyVersionInfo"]); a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x3C0); a.mov_reg_imm64(RDX, 0x04); a.mov_reg_reg(R8, R13)
            a.call_iat(iat["RtlVerifyVersionInfo"]); _expect_eax(a, 0xC0000059, 0xC0000D05, "epilog")

            # VER_SUITENAME: AND(6) fails for 0x0101, OR(7) passes for 0x0101
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x40); a.mov_reg_imm64(R8, 6)
            a.call_iat(iat["VerSetConditionMask"]); a.mov_reg_reg(R8, RAX)
            a.lea_reg_rva(RCX, DATA_RVA + 0x500); a.mov_reg_imm64(RDX, 0x40)
            a.call_iat(iat["RtlVerifyVersionInfo"]); _expect_eax(a, 0xC0000059, 0xC0000D06, "epilog")
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x40); a.mov_reg_imm64(R8, 7)
            a.call_iat(iat["VerSetConditionMask"]); a.mov_reg_reg(R8, RAX)
            a.lea_reg_rva(RCX, DATA_RVA + 0x500); a.mov_reg_imm64(RDX, 0x40)
            a.call_iat(iat["RtlVerifyVersionInfo"]); a.fail_if_nonzero_eax(7, "epilog")

            # VER_PRODUCT_TYPE: == 1 pass, == 3 fail
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x80); a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["VerSetConditionMask"]); a.mov_reg_reg(R13, RAX)
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.mov_reg_imm64(RDX, 0x80); a.mov_reg_reg(R8, R13)
            a.call_iat(iat["RtlVerifyVersionInfo"]); a.fail_if_nonzero_eax(8, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x640); a.mov_reg_imm64(RDX, 0x80); a.mov_reg_reg(R8, R13)
            a.call_iat(iat["RtlVerifyVersionInfo"]); _expect_eax(a, 0xC0000059, 0xC0000D09, "epilog")

            # Invalid TypeMask=0 -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlVerifyVersionInfo"]); _expect_eax(a, 0xC000000D, 0xC0000D0A, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38); a.pop_reg(R13); a.pop_reg(R12); a.ret()

        image = build_sys(imports, build, bytes(data))
        self._run_sys(image, "verify_ver_test.sys")

    def test_crc32_crt_and_persisted_state(self) -> None:
        """Test RtlComputeCrc32, qsort, bsearch, wcsnlen/strnlen, RtlAnsiCharToUnicodeChar, StartRoutines, PersistedState, LogUnexpected."""
        imports = [
            "RtlComputeCrc32", "qsort", "bsearch", "wcsnlen", "strnlen",
            "RtlAnsiCharToUnicodeChar", "RtlInvokeStartRoutines",
            "RtlGetPersistedStateLocation", "RtlLogUnexpectedCodepath",
        ]
        data = bytearray(DATA_SIZE)
        data[0x000:0x009] = b"123456789"
        # Unsorted int32 array at +0x040 (6 items)
        struct.pack_into("<6i", data, 0x040, 42, -7, 100, 0, -100, 15)
        struct.pack_into("<i", data, 0x060, 15)   # search hit
        struct.pack_into("<i", data, 0x064, 77)   # search miss
        data[0x080:0x086] = b"hello\x00"
        w = "wide!".encode("utf-16le") + b"\x00\x00"
        data[0x0A0 : 0x0A0 + len(w)] = w
        # ANSI test string at +0x0D0: "A\xE9\x00" (0xE9 = U+00E9 in CP1252)
        data[0x0D0:0x0D3] = b"A\xE9\x00"
        # PersistedState strings
        src_id = "SynthSrcId".encode("utf-16le") + b"\x00\x00"
        def_path = "\\Registry\\Machine\\Software\\Default".encode("utf-16le") + b"\x00\x00"
        data[0x200 : 0x200 + len(src_id)] = src_id
        data[0x240 : 0x240 + len(def_path)] = def_path

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # Comparator: int cmp(int32* a, int32* b) { return *a - *b; }
            a.label("cmp_i32")
            _load_reg_mem32(a, RAX, RCX, 0)
            _load_reg_mem32(a, R10, RDX, 0)
            a.emit(b"\x44\x29\xD0")  # sub eax, r10d
            a.ret()

            # Start routine 0 (mask 0x1): sets bit 0x1 in DATA+0x190, appends '1' (0x11) to log at DATA+0x188
            a.label("sr_0")
            a.mov_rax_rva64(DATA_RVA + 0x190); a.emit(b"\x48\x83\xC8\x01"); a.mov_rva64_rax(DATA_RVA + 0x190)
            a.mov_rax_rva64(DATA_RVA + 0x180); _emit_add_reg_imm(a, RAX, 1); a.mov_rva64_rax(DATA_RVA + 0x180)
            a.xor_reg_reg(RAX); a.ret()

            # Stop routine 0: clears bit 0x1, records rollback marker 0xAA in DATA+0x198
            a.label("stop_0")
            a.mov_rax_rva64(DATA_RVA + 0x190); a.emit(b"\x48\x83\xE0\xFE"); a.mov_rva64_rax(DATA_RVA + 0x190)
            a.mov_reg_imm64(RAX, 0xAA); a.mov_rva64_rax(DATA_RVA + 0x198)
            a.ret()

            # Start routine fail (mask 0x4): returns 0xC0000001 without setting bit 0x4
            a.label("sr_fail")
            a.mov_rax_rva64(DATA_RVA + 0x180); _emit_add_reg_imm(a, RAX, 1); a.mov_rva64_rax(DATA_RVA + 0x180)
            a.mov_reg_imm64(RAX, 0xC0000001); a.ret()

            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x48)

            # CRC32 full & incremental & length<=0
            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x000); a.mov_reg_imm64(R8, 9)
            a.call_iat(iat["RtlComputeCrc32"]); _expect_eax(a, 0xCBF43926, 0xC0000D01, "epilog")
            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x000); a.mov_reg_imm64(R8, 4)
            a.call_iat(iat["RtlComputeCrc32"]); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x004); a.mov_reg_imm64(R8, 5)
            a.call_iat(iat["RtlComputeCrc32"]); _expect_eax(a, 0xCBF43926, 0xC0000D02, "epilog")
            a.mov_reg_imm64(RCX, 0x12345678); a.lea_reg_rva(RDX, DATA_RVA + 0x000); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlComputeCrc32"]); _expect_eax(a, 0x12345678, 0xC0000D03, "epilog")

            # qsort with negative deltas
            a.lea_reg_rva(RCX, DATA_RVA + 0x040); a.mov_reg_imm64(RDX, 6); a.mov_reg_imm64(R8, 4)
            a.lea_reg_label(R9, "cmp_i32"); a.call_iat(iat["qsort"])
            # Verify sorted: [-100, -7, 0, 15, 42, 100]
            a.lea_reg_rva(R12, DATA_RVA + 0x040)
            for idx, exp in enumerate((-100, -7, 0, 15, 42, 100)):
                _load_reg_mem32(a, RAX, R12, idx * 4)
                _expect_eax(a, exp & 0xFFFFFFFF, 0xC0000D10 + idx, "epilog")

            # bsearch hit (15 at index 3) and miss (77 -> NULL)
            a.lea_reg_rva(RCX, DATA_RVA + 0x060); a.lea_reg_rva(RDX, DATA_RVA + 0x040)
            a.mov_reg_imm64(R8, 6); a.mov_reg_imm64(R9, 4)
            a.lea_reg_label(RAX, "cmp_i32"); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["bsearch"])
            a.lea_reg_rva(R10, DATA_RVA + 0x040 + 3 * 4)
            _emit_cmp_reg_reg(a, RAX, R10); a.jnz("fail_bsearch_hit")
            a.lea_reg_rva(RCX, DATA_RVA + 0x064); a.lea_reg_rva(RDX, DATA_RVA + 0x040)
            a.mov_reg_imm64(R8, 6); a.mov_reg_imm64(R9, 4)
            a.lea_reg_label(RAX, "cmp_i32"); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["bsearch"]); _expect_rax(a, 0, 0xC0000D21, "epilog")

            # strnlen & wcsnlen
            a.lea_reg_rva(RCX, DATA_RVA + 0x080); a.mov_reg_imm64(RDX, 32)
            a.call_iat(iat["strnlen"]); _expect_rax(a, 5, 0xC0000D30, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x080); a.mov_reg_imm64(RDX, 3)
            a.call_iat(iat["strnlen"]); _expect_rax(a, 3, 0xC0000D31, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x0A0); a.mov_reg_imm64(RDX, 32)
            a.call_iat(iat["wcsnlen"]); _expect_rax(a, 5, 0xC0000D32, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x0A0); a.mov_reg_imm64(RDX, 2)
            a.call_iat(iat["wcsnlen"]); _expect_rax(a, 2, 0xC0000D33, "epilog")

            # RtlAnsiCharToUnicodeChar (CP1252): 'A' -> 0x41, 0xE9 -> 0x00E9, '\0' -> 0
            a.lea_reg_rva(RAX, DATA_RVA + 0x0D0); a.mov_rva64_rax(DATA_RVA + 0x0E0)
            a.lea_reg_rva(RCX, DATA_RVA + 0x0E0); a.call_iat(iat["RtlAnsiCharToUnicodeChar"])
            _expect_eax(a, 0x41, 0xC0000D40, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x0E0); a.call_iat(iat["RtlAnsiCharToUnicodeChar"])
            _expect_eax(a, 0xE9, 0xC0000D41, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x0E0); a.call_iat(iat["RtlAnsiCharToUnicodeChar"])
            _expect_eax(a, 0, 0xC0000D42, "epilog")

            # RtlInvokeStartRoutines (24-byte {FlagMask, StartRoutine, StopRoutine} ABI):
            # Initial flags = 0x2 (bit 1 pre-set -> entry 1 skipped!)
            # entry 0: mask=0x1, start=sr_0,    stop=stop_0   -> runs, sets 0x1, count=1
            # entry 1: mask=0x2, start=sr_fail, stop=0        -> skipped (bit 0x2 already set)
            # entry 2: mask=0x4, start=sr_fail, stop=0        -> runs, count=2, fails 0xC0000001 -> rolls back entry 0 (stop_0 sets DATA+0x198=0xAA)
            a.mov_reg_imm64(RAX, 0x2); a.mov_rva64_rax(DATA_RVA + 0x190)
            a.mov_reg_imm64(RAX, 0x1); a.mov_rva64_rax(DATA_RVA + 0x100)
            a.lea_reg_label(RAX, "sr_0"); a.mov_rva64_rax(DATA_RVA + 0x108)
            a.lea_reg_label(RAX, "stop_0"); a.mov_rva64_rax(DATA_RVA + 0x110)
            a.mov_reg_imm64(RAX, 0x2); a.mov_rva64_rax(DATA_RVA + 0x118)
            a.lea_reg_label(RAX, "sr_fail"); a.mov_rva64_rax(DATA_RVA + 0x120)
            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x128)
            a.mov_reg_imm64(RAX, 0x4); a.mov_rva64_rax(DATA_RVA + 0x130)
            a.lea_reg_label(RAX, "sr_fail"); a.mov_rva64_rax(DATA_RVA + 0x138)
            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x140)
            a.lea_reg_rva(RCX, DATA_RVA + 0x100); a.mov_reg_imm64(RDX, 3); a.lea_reg_rva(R8, DATA_RVA + 0x190)
            a.call_iat(iat["RtlInvokeStartRoutines"])
            _expect_eax(a, 0xC0000001, 0xC0000D50, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x180); _expect_rax(a, 2, 0xC0000D51, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x198); _expect_rax(a, 0xAA, 0xC0000D52, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x190); _expect_rax(a, 0x2, 0xC0000D53, "epilog")

            # RtlGetPersistedStateLocation: no DefaultPath -> 0xC0000034
            a.lea_reg_rva(RCX, DATA_RVA + 0x200); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x300); a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x100); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x2F0); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["RtlGetPersistedStateLocation"])
            _expect_eax(a, 0xC0000034, 0xC0000D60, "epilog")

            # With DefaultPath & tiny buffer -> 0xC0000023
            a.lea_reg_rva(RCX, DATA_RVA + 0x200); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x240); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x300); a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x2F0); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["RtlGetPersistedStateLocation"])
            _expect_eax(a, 0xC0000023, 0xC0000D61, "epilog")

            # With DefaultPath & sufficient buffer -> 0
            a.lea_reg_rva(RCX, DATA_RVA + 0x200); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x240); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x300); a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 0x100); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x2F0); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["RtlGetPersistedStateLocation"])
            a.fail_if_nonzero_eax(0x62, "epilog")

            # RtlLogUnexpectedCodepath (deduped)
            a.mov_reg_imm64(RCX, 0xDEAD1234); a.call_iat(iat["RtlLogUnexpectedCodepath"])
            a.mov_reg_imm64(RCX, 0xDEAD1234); a.call_iat(iat["RtlLogUnexpectedCodepath"])

            a.xor_reg_reg(RAX); a.jmp_label("epilog")
            a.label("fail_bsearch_hit"); a.mov_reg_imm64(RAX, 0xC0000D20)
            a.label("epilog")
            a.add_rsp(0x48); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry

        image = build_sys(imports, build, bytes(data))
        self._run_sys(image, "crc_crt_test.sys")

    def test_feature_usage_apis(self) -> None:
        """Test register -> arm flush -> record -> unregister (0x0, repeat 0xC0000225)."""
        imports = [
            "RtlRegisterFeatureUsageProvider",
            "RtlUnregisterFeatureUsageProvider",
            "RtlNotifyFeatureUsage",
            "RtlRecordFeatureUsage",
            "RtlArmFeatureUsageProviderFlushNotification",
        ]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IHH", data, 0x010, 0x123456, 1, 2)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12); a.sub_rsp(0x28)

            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x000)
            a.call_iat(iat["RtlRegisterFeatureUsageProvider"]); a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x000); a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["RtlArmFeatureUsageProviderFlushNotification"]); a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x010)
            a.call_iat(iat["RtlNotifyFeatureUsage"]); a.fail_if_nonzero_eax(3, "epilog")

            a.mov_reg_imm64(RCX, 0x123456); a.mov_reg_imm64(RDX, 1); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.call_iat(iat["RtlRecordFeatureUsage"]); a.fail_if_nonzero_eax(4, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["RtlUnregisterFeatureUsageProvider"]); a.fail_if_nonzero_eax(5, "epilog")

            # Repeat unregister -> STATUS_NOT_FOUND (0xC0000225)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["RtlUnregisterFeatureUsageProvider"]); _expect_eax(a, 0xC0000225, 0xC0000D06, "epilog")

            # Arm unregistered handle -> STATUS_NOT_FOUND (0xC0000225)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["RtlArmFeatureUsageProviderFlushNotification"]); _expect_eax(a, 0xC0000225, 0xC0000D07, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28); a.pop_reg(R12); a.ret()

        image = build_sys(imports, build, bytes(data))
        self._run_sys(image, "feature_usage_test.sys")


if __name__ == "__main__":
    unittest.main()
