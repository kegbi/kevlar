#!/usr/bin/env python3
"""Integration tests for WDF class libraries, PnP/Power lifecycle, FileObject callbacks, and ZwNotifyChangeKey."""
from __future__ import annotations

import json
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R12, R13, R14, R15, Asm64, KevlarTestBase
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R12, R13, R14, R15, Asm64, KevlarTestBase  # type: ignore[no-redef]

TEXT_RVA, TEXT_SIZE = 0x1000, 0x3000
RDATA_RVA, RDATA_SIZE = 0x4000, 0x2000
DATA_RVA, DATA_SIZE = 0x6000, 0x4000
IMG_SIZE = 0xA000
DRV_BASE = 0xFFFFF80100000000

# {49215DFF-F5AC-4901-8588-AB3D540F6021}
GUID_WDF_LOADER_IFC = struct.pack("<IHH8B", 0x49215DFF, 0xF5AC, 0x4901, 0x85, 0x88, 0xAB, 0x3D, 0x54, 0x0F, 0x60, 0x21)
GUID_UNKNOWN = struct.pack("<IHH8B", 0x11223344, 0x5566, 0x7788, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00)


def _load_wdf_indices() -> dict[str, int]:
    hdr = Path(__file__).resolve().parents[1] / "KEVLAR" / "api" / "wdf" / "wdf_func_enum.h"
    text = hdr.read_text(encoding="utf-8")
    out: dict[str, int] = {}
    for m in re.finditer(r"(Wdf\w+TableIndex)\s*=\s*(\d+)", text):
        out[m.group(1)] = int(m.group(2))
    return out


WDF = _load_wdf_indices()


def build_multi_dll_sys(dll_imports: list[tuple[str, list[str]]], code_builder, data_blob: bytes = b"") -> bytes:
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
        db = dll_name.encode("ascii") + b"\x00"
        dll_rva = RDATA_RVA + str_off
        rdata[str_off : str_off + len(db)] = db
        str_off += (len(db) + 1) & ~1
        this_ilt, this_iat = ilt_base + cur_slot * 8, iat_base + cur_slot * 8
        for fn in fns:
            fb = fn.encode("ascii") + b"\x00"
            struct.pack_into("<H", rdata, str_off, 0)
            rdata[str_off + 2 : str_off + 2 + len(fb)] = fb
            hint_rva = RDATA_RVA + str_off
            struct.pack_into("<Q", rdata, ilt_base + cur_slot * 8, hint_rva)
            struct.pack_into("<Q", rdata, iat_base + cur_slot * 8, hint_rva)
            iat_rvas[f"{dll_name}!{fn}"] = RDATA_RVA + iat_base + cur_slot * 8
            iat_rvas.setdefault(fn, RDATA_RVA + iat_base + cur_slot * 8)
            str_off += (2 + len(fb) + 1) & ~1
            cur_slot += 1
        cur_slot += 1
        struct.pack_into("<IIIII", rdata, d_idx * 20, RDATA_RVA + this_ilt, 0, 0, dll_rva, RDATA_RVA + this_iat)

    asm = Asm64(base_rva=TEXT_RVA)
    entry_rva = code_builder(asm, iat_rvas) or TEXT_RVA
    text_bytes = asm.finalize()
    assert len(text_bytes) <= TEXT_SIZE and len(data_blob) <= DATA_SIZE

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 3, 0, 0, 0, 0xF0, 0x0022)
    opt = 0x98
    struct.pack_into("<HBBIIIII", hdr, opt, 0x020B, 14, 0, TEXT_SIZE, RDATA_SIZE + DATA_SIZE, 0, entry_rva, TEXT_RVA)
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII", hdr, opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, IMG_SIZE, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16,
    )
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


def _call_wdf(a: Asm64, table_ptr_rva: int, index_name: str) -> None:
    slot = WDF[index_name]
    a.mov_rax_rva64(table_ptr_rva)
    a.emit(b"\x48\x8B\x80" + struct.pack("<I", slot * 8))
    a.call_rax()


def _expect_eax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_ok_{fail_code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _log_event(a: Asm64, log_rva: int, event_id: int, arg_reg: int | None = None) -> None:
    # Layout: +0x00 uint32 count, +0x08 + i*16 { uint64 id, uint64 arg }
    a.lea_reg_rva(R10, log_rva)
    a.emit(b"\x45\x8B\x1A")                             # mov r11d, [r10]
    a.emit(b"\x41\xFF\x02")                             # inc dword [r10]
    a.emit(b"\x49\xC1\xE3\x04")                         # shl r11, 4
    a.emit(b"\x4F\x8D\x5C\x1A\x08")                     # lea r11, [r10 + r11 + 8]
    a.emit(b"\x49\xC7\x03" + struct.pack("<I", event_id))
    if arg_reg is not None:
        rex = 0x49 | (0x04 if arg_reg >= 8 else 0)
        a.emit(bytes([rex, 0x89, 0x43 | ((arg_reg & 7) << 3), 0x08]))


def _emit_init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


def _emit_init_oa(a: Asm64, oa_rva: int, root_reg: int | None, us_rva: int) -> None:
    a.lea_reg_rva(RAX, oa_rva)
    a.emit(b"\xC7\x00\x30\x00\x00\x00")                 # Length = 0x30
    if root_reg is None:
        a.emit(b"\x48\xC7\x40\x08\x00\x00\x00\x00")     # RootDirectory = 0
    else:
        rex = 0x48 | (0x04 if root_reg >= 8 else 0)
        a.emit(bytes([rex, 0x89, 0x40 | ((root_reg & 7) << 3), 0x08]))
    a.lea_reg_rva(R10, us_rva)
    a.emit(b"\x4C\x89\x50\x10")                         # ObjectName
    a.emit(b"\xC7\x40\x18\x40\x00\x00\x00")             # Attributes = OBJ_CASE_INSENSITIVE


def _emit_bind_wdf(a: Asm64, iat: dict[str, int], epilog: str) -> None:
    a.lea_reg_rva(R10, DATA_RVA + 0x000)
    a.lea_reg_rva(RAX, DATA_RVA + 0x080)
    a.emit(b"\x49\x89\x42\x08")                         # Component
    a.lea_reg_rva(RAX, DATA_RVA + 0x1000)
    a.emit(b"\x49\x89\x42\x20")                         # FuncTable
    a.mov_reg_reg(R8, R10)
    a.lea_reg_rva(R9, DATA_RVA + 0x500)                 # &Globals
    a.call_iat(iat["wdfldr.sys!WdfVersionBind"])
    _expect_eax(a, 0, 0xE001, epilog)


def _read_event_log(path: Path) -> list[tuple[int, int]]:
    raw = path.read_bytes()
    (count,) = struct.unpack_from("<I", raw, 0)
    out: list[tuple[int, int]] = []
    for i in range(min(count, (len(raw) - 8) // 16)):
        ev_id, arg = struct.unpack_from("<QQ", raw, 8 + i * 16)
        out.append((ev_id, arg))
    return out


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestWdfLifecycleAndRegNotify(KevlarTestBase):
    def _assert_clean_entry(self, cp, summary: dict) -> None:
        self.assertEqual(int(summary["driver_entry_status"], 16), 0,
                         json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:])

    def test_wdf_class_library_and_loader_interface(self) -> None:
        imports = [
            ("wdfldr.sys", [
                "WdfRegisterClassLibrary",
                "WdfDeregisterClassLibrary",
                "WdfLdrQueryInterface",
            ]),
        ]
        data = bytearray(DATA_SIZE)
        # 0x000: WDF_CLASS_LIBRARY_INFO_X64 (valid, size 0x30: Size, Major, Minor, Build, Init, Deinit, Bind, Unbind)
        struct.pack_into("<IIIIQQQQ", data, 0x000, 0x30, 1, 15, 0, 0, 0, 0, 0)
        # 0x060: short WDF_CLASS_LIBRARY_INFO_X64 (size 0x20)
        struct.pack_into("<II", data, 0x060, 0x20, 0)
        # 0x080: GUID_WDF_LOADER_INTERFACE_STANDARD
        data[0x080 : 0x080 + 16] = GUID_WDF_LOADER_IFC
        # 0x090: GUID_UNKNOWN
        data[0x090 : 0x090 + 16] = GUID_UNKNOWN
        # 0x0C0: WDF_LOADER_INTERFACE_X64 (size 0x30)
        struct.pack_into("<QII", data, 0x0C0, 0, 0x30, 0)
        # 0x100: short WDF_LOADER_INTERFACE_X64 (size 0x18)
        struct.pack_into("<QII", data, 0x100, 0, 0x18, 0)
        # 0x140: unknown GUID interface (size 0x30)
        struct.pack_into("<QII", data, 0x140, 0, 0x30, 0)
        # 0x200: counters [0]=init_count, [4]=deinit_count

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("cb_init")
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.emit(b"\xFF\x00")
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("cb_deinit")
            a.lea_reg_rva(RAX, DATA_RVA + 0x204)
            a.emit(b"\xFF\x00")
            a.xor_reg_reg(RAX)
            a.ret()

            entry = a.label("entry")
            a.sub_rsp(0x38)

            # Set Init/Deinit pointers on valid class library info (real x64 offsets: +0x10, +0x18).
            a.lea_reg_rva(R10, DATA_RVA + 0x000)
            a.lea_reg_label(RAX, "cb_init")
            a.emit(b"\x49\x89\x42\x10")
            a.lea_reg_label(RAX, "cb_deinit")
            a.emit(b"\x49\x89\x42\x18")

            # Short size -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x060)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["wdfldr.sys!WdfRegisterClassLibrary"])
            _expect_eax(a, 0xC000000D, 0xE101, "epilog")

            # Register valid -> 0 (init called once)
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["wdfldr.sys!WdfRegisterClassLibrary"])
            _expect_eax(a, 0, 0xE102, "epilog")

            # Duplicate -> 0xC0000035
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["wdfldr.sys!WdfRegisterClassLibrary"])
            _expect_eax(a, 0xC0000035, 0xE103, "epilog")

            # Deregister valid -> 0 (deinit called once)
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.call_iat(iat["wdfldr.sys!WdfDeregisterClassLibrary"])
            _expect_eax(a, 0, 0xE104, "epilog")

            # Repeat deregister -> 0xC0000034
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.call_iat(iat["wdfldr.sys!WdfDeregisterClassLibrary"])
            _expect_eax(a, 0xC0000034, 0xE105, "epilog")

            # WdfLdrQueryInterface(NULL) -> 0xC00000BB
            a.xor_reg_reg(RCX)
            a.call_iat(iat["wdfldr.sys!WdfLdrQueryInterface"])
            _expect_eax(a, 0xC00000BB, 0xE106, "epilog")

            # Unknown GUID -> 0xC00000BB
            a.lea_reg_rva(R10, DATA_RVA + 0x140)
            a.lea_reg_rva(RAX, DATA_RVA + 0x090)
            a.emit(b"\x49\x89\x02")
            a.mov_reg_reg(RCX, R10)
            a.call_iat(iat["wdfldr.sys!WdfLdrQueryInterface"])
            _expect_eax(a, 0xC00000BB, 0xE107, "epilog")

            # Standard GUID with size 0x18 -> 0xC000000D
            a.lea_reg_rva(R10, DATA_RVA + 0x100)
            a.lea_reg_rva(RAX, DATA_RVA + 0x080)
            a.emit(b"\x49\x89\x02")
            a.mov_reg_reg(RCX, R10)
            a.call_iat(iat["wdfldr.sys!WdfLdrQueryInterface"])
            _expect_eax(a, 0xC000000D, 0xE108, "epilog")

            # Standard GUID with size 0x30 -> 0
            a.lea_reg_rva(R10, DATA_RVA + 0x0C0)
            a.lea_reg_rva(RAX, DATA_RVA + 0x080)
            a.emit(b"\x49\x89\x02")
            a.mov_reg_reg(RCX, R10)
            a.call_iat(iat["wdfldr.sys!WdfLdrQueryInterface"])
            _expect_eax(a, 0, 0xE109, "epilog")

            # Call populated DiagnosticsValueByNameAsULONG (+0x28) -> 0xC0000034
            a.lea_reg_rva(RAX, DATA_RVA + 0x0C0)
            a.emit(b"\x48\x8B\x40\x28")
            a.fail_if_zero(10, "epilog")
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_rax()
            _expect_eax(a, 0xC0000034, 0xE10A, "epilog")

            # Verify init_count == 1 and deinit_count == 1
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.emit(b"\x8B\x00")
            _expect_eax(a, 1, 0xE10B, "epilog")
            a.lea_reg_rva(RAX, DATA_RVA + 0x204)
            a.emit(b"\x8B\x00")
            _expect_eax(a, 1, 0xE10C, "epilog")

            # Call populated RegisterLibrary (+0x10) on valid class info -> 0, then deregister -> 0
            a.lea_reg_rva(RAX, DATA_RVA + 0x0C0)
            a.emit(b"\x48\x8B\x40\x10")
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_rax()
            _expect_eax(a, 0, 0xE10D, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x000)
            a.call_iat(iat["wdfldr.sys!WdfDeregisterClassLibrary"])
            _expect_eax(a, 0, 0xE10E, "epilog")

            # Final counts: init=2, deinit=2
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.emit(b"\x8B\x00")
            _expect_eax(a, 2, 0xE10F, "epilog")
            a.lea_reg_rva(RAX, DATA_RVA + 0x204)
            a.emit(b"\x8B\x00")
            _expect_eax(a, 2, 0xE110, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(
                Path(td),
                build_multi_dll_sys(imports, build, bytes(data)),
                driver_name="wdf_clslib.sys",
                timeout_sec=30,
            )
            self._assert_clean_entry(cp, summary)

    def test_wdf_fdo_pnp_power_lifecycle(self) -> None:
        imports = [("wdfldr.sys", ["WdfVersionBind", "WdfVersionUnbind"])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IIQIIIIQQ", data, 0x000, 0x30, 0, 0, 1, 15, 0, 444, 0, 0)
        comp = "KdfPnp".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(comp)] = comp
        struct.pack_into("<IIQQIIQQQ", data, 0x280, 0x38, 0, 0, 0, 0, 0, 0, 0, 0)
        struct.pack_into("<IIQQII", data, 0x2C0, 0x20, 0, 0, 0, 0, 0x504E5057)
        struct.pack_into("<IIQQQQQQ", data, 0x300, 0x38, 0, 0, 0, 0, 0, 0, 0)

        EV_PREP, EV_D0ENTRY, EV_D0EXIT, EV_REL, EV_CLEANUP, EV_DESTROY = 1, 2, 3, 4, 5, 6

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("cb_prep")
            _log_event(a, DATA_RVA + 0x600, EV_PREP, RDX)
            a.xor_reg_reg(RAX); a.ret()

            a.label("cb_d0entry")
            _log_event(a, DATA_RVA + 0x600, EV_D0ENTRY, RDX)
            a.xor_reg_reg(RAX); a.ret()

            a.label("cb_d0exit")
            _log_event(a, DATA_RVA + 0x600, EV_D0EXIT, RDX)
            a.xor_reg_reg(RAX); a.ret()

            a.label("cb_rel")
            _log_event(a, DATA_RVA + 0x600, EV_REL, RDX)
            a.xor_reg_reg(RAX); a.ret()

            a.label("cb_cleanup")
            _log_event(a, DATA_RVA + 0x600, EV_CLEANUP, RCX)
            a.ret()

            a.label("cb_destroy")
            _log_event(a, DATA_RVA + 0x600, EV_DESTROY, RCX)
            a.ret()

            a.label("cb_dev_add")
            a.push_reg(R12); a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RDX)
            a.lea_reg_rva(R10, DATA_RVA + 0x300)
            a.lea_reg_label(RAX, "cb_d0entry"); a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_label(RAX, "cb_d0exit");  a.emit(b"\x49\x89\x42\x18")
            a.lea_reg_label(RAX, "cb_prep");    a.emit(b"\x49\x89\x42\x28")
            a.lea_reg_label(RAX, "cb_rel");     a.emit(b"\x49\x89\x42\x30")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_reg(R8, R10)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitSetPnpPowerEventCallbacksTableIndex")

            a.lea_reg_rva(R10, DATA_RVA + 0x280)
            a.lea_reg_label(RAX, "cb_cleanup"); a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_label(RAX, "cb_destroy"); a.emit(b"\x49\x89\x42\x10")
            a.lea_reg_rva(RAX, DATA_RVA + 0x518)
            a.emit(b"\x4C\x89\x20")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x518)
            a.lea_reg_rva(R8, DATA_RVA + 0x280)
            a.lea_reg_rva(R9, DATA_RVA + 0x510)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateTableIndex")
            a.add_rsp(0x38); a.pop_reg(R12); a.ret()

            entry = a.label("entry")
            a.sub_rsp(0x48)
            _emit_bind_wdf(a, iat, "epilog")
            a.lea_reg_rva(R10, DATA_RVA + 0x2C0)
            a.lea_reg_label(RAX, "cb_dev_add"); a.emit(b"\x49\x89\x42\x08")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0); a.mov_reg_imm64(R8, 0); a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R10)
            a.lea_reg_rva(RAX, DATA_RVA + 0x508); a.mov_rsp_off_reg(0x28, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverCreateTableIndex")
            _expect_eax(a, 0, 0xE201, "epilog")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            log_path = tdp / "events.bin"
            handles_path = tdp / "handles.bin"
            replay = tdp / "replay.json"
            replay.write_text(json.dumps([
                {"op": "fire_wdf_device_add", "pdo": 0},
                {"op": "unload"},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x600, "size": 0x100, "out_file": str(log_path)},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x510, "size": 0x08, "out_file": str(handles_path)},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(
                tdp,
                build_multi_dll_sys(imports, build, bytes(data)),
                extra_args=["--replay-ioctl", str(replay)],
                driver_name="wdf_pnp.sys",
                timeout_sec=45,
            )
            self._assert_clean_entry(cp, summary)
            events = _read_event_log(log_path)
            ids = [e[0] for e in events]
            self.assertEqual(
                ids,
                [EV_PREP, EV_D0ENTRY, EV_D0EXIT, EV_REL, EV_CLEANUP, EV_DESTROY],
                f"events={events}\n{cp.stdout[-2500:]}",
            )
            (fdo_h,) = struct.unpack("<Q", handles_path.read_bytes())
            self.assertNotEqual(fdo_h, 0)
            self.assertEqual(events[0], (EV_PREP, 0))
            self.assertEqual(events[1], (EV_D0ENTRY, 5))
            self.assertEqual(events[2], (EV_D0EXIT, 5))
            self.assertEqual(events[3], (EV_REL, 0))
            self.assertEqual(events[4], (EV_CLEANUP, fdo_h))
            self.assertEqual(events[5], (EV_DESTROY, fdo_h))

    def test_wdf_fileobject_config_create_cleanup_close(self) -> None:
        imports = [("wdfldr.sys", ["WdfVersionBind", "WdfVersionUnbind"])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IIQIIIIQQ", data, 0x000, 0x30, 0, 0, 1, 15, 0, 444, 0, 0)
        comp = "KdfFo".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(comp)] = comp
        dev_name = "\\Device\\KevlarWdfFoTest".encode("utf-16le") + b"\x00\x00"
        data[0x100 : 0x100 + len(dev_name)] = dev_name
        struct.pack_into("<IIQQII", data, 0x2C0, 0x20, 0, 0, 0, 0, 0x4F464457)
        # WDF_FILEOBJECT_CONFIG_X64 at 0x340 (size 0x28)
        struct.pack_into("<IIQQQII", data, 0x340, 0x28, 0, 0, 0, 0, 2, 1)

        EV_CREATE, EV_FO_CLEANUP, EV_FO_CLOSE = 10, 11, 12

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("cb_fo_create")  # (dev, req, fo)
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)
            a.mov_reg_reg(R13, RDX)
            a.mov_reg_reg(R14, R8)
            _log_event(a, DATA_RVA + 0x600, EV_CREATE, R14)
            a.lea_reg_rva(RAX, DATA_RVA + 0x520)
            a.emit(b"\x4C\x89\x30")

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R14)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfFileObjectGetDeviceTableIndex")
            a.mov_rva64_rax(DATA_RVA + 0x538)

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R14)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfFileObjectWdmGetFileObjectTableIndex")
            a.mov_rva64_rax(DATA_RVA + 0x540)

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            a.mov_rax_rva64(DATA_RVA + 0x540); a.mov_reg_reg(R8, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceGetFileObjectTableIndex")
            a.mov_rva64_rax(DATA_RVA + 0x548)

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R13)
            a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestCompleteTableIndex")
            a.add_rsp(0x30); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()

            a.label("cb_fo_cleanup")  # (fo)
            _log_event(a, DATA_RVA + 0x600, EV_FO_CLEANUP, RCX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x528)
            a.emit(b"\x48\x89\x08")
            a.ret()

            a.label("cb_fo_close")  # (fo)
            _log_event(a, DATA_RVA + 0x600, EV_FO_CLOSE, RCX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x530)
            a.emit(b"\x48\x89\x08")
            a.ret()

            entry = a.label("entry")
            a.sub_rsp(0x48)
            _emit_bind_wdf(a, iat, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0); a.mov_reg_imm64(R8, 0); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x2C0); a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x508); a.mov_rsp_off_reg(0x28, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverCreateTableIndex")
            _expect_eax(a, 0, 0xE211, "epilog")

            # Allocate control device init so DeviceTracker::GetFirst() points to this WDF device.
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x508); a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfControlDeviceInitAllocateTableIndex")
            a.fail_if_zero(0x12, "epilog")
            a.mov_rva64_rax(DATA_RVA + 0x518)

            _emit_init_us(a, DATA_RVA + 0x200, DATA_RVA + 0x100, len("\\Device\\KevlarWdfFoTest") * 2)
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x518); a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x200)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitAssignNameTableIndex")
            _expect_eax(a, 0, 0xE213, "epilog")

            # Set WDF_FILEOBJECT_CONFIG_X64 (EvtFileClose @ 0x10, EvtFileCleanup @ 0x18!)
            a.lea_reg_rva(R10, DATA_RVA + 0x340)
            a.lea_reg_label(RAX, "cb_fo_create");  a.emit(b"\x49\x89\x42\x08")
            a.lea_reg_label(RAX, "cb_fo_close");   a.emit(b"\x49\x89\x42\x10")
            a.lea_reg_label(RAX, "cb_fo_cleanup"); a.emit(b"\x49\x89\x42\x18")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x518); a.mov_reg_reg(RDX, RAX)
            a.mov_reg_reg(R8, R10)
            a.xor_reg_reg(R9)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitSetFileObjectConfigTableIndex")

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x518)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, DATA_RVA + 0x510)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateTableIndex")
            _expect_eax(a, 0, 0xE214, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x510); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfControlFinishInitializingTableIndex")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            log_path = tdp / "fo_events.bin"
            handles_path = tdp / "fo_handles.bin"
            replay = tdp / "replay.json"
            replay.write_text(json.dumps([
                {"op": "create"},
                {"op": "cleanup"},
                {"op": "close"},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x600, "size": 0x100, "out_file": str(log_path)},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x510, "size": 0x40, "out_file": str(handles_path)},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(
                tdp,
                build_multi_dll_sys(imports, build, bytes(data)),
                extra_args=["--replay-ioctl", str(replay)],
                driver_name="wdf_fo.sys",
                timeout_sec=45,
            )
            self._assert_clean_entry(cp, summary)
            events = _read_event_log(log_path)
            ids = [e[0] for e in events]
            self.assertEqual(ids, [EV_CREATE, EV_FO_CLEANUP, EV_FO_CLOSE], f"events={events}\n{cp.stdout[-2500:]}")
            dev_h, _init_slot, create_fo, cleanup_fo, close_fo, fo_dev, wdm_fo, dev_get_fo = struct.unpack(
                "<8Q", handles_path.read_bytes()
            )
            self.assertNotEqual(dev_h, 0)
            self.assertNotEqual(create_fo, 0)
            self.assertEqual(create_fo, cleanup_fo, "FO mismatch between create and cleanup")
            self.assertEqual(create_fo, close_fo, "FO mismatch between create and close")
            self.assertEqual(fo_dev, dev_h, "WdfFileObjectGetDevice mismatch")
            self.assertNotEqual(wdm_fo, 0, "WdfFileObjectWdmGetFileObject was null")
            self.assertEqual(dev_get_fo, create_fo, "WdfDeviceGetFileObject mismatch")

    def test_zw_notify_change_key(self) -> None:
        imports = [
            ("ntoskrnl.exe", [
                "ZwCreateKey",
                "ZwSetValueKey",
                "ZwNotifyChangeKey",
                "ZwClose",
                "ZwCreateEvent",
                "ZwWaitForSingleObject",
            ]),
        ]
        data = bytearray(DATA_SIZE)
        k_root = "\\Registry\\Machine\\Software\\KevlarNotifyTest"
        k_child = "Child"
        k_grand = "GrandChild"
        v_name = "TestVal"
        for off, s in (
            (0x000, k_root),
            (0x100, k_child),
            (0x140, k_grand),
            (0x180, v_name),
        ):
            enc = s.encode("utf-16le") + b"\x00\x00"
            data[off : off + len(enc)] = enc
        # UNICODE_STRING slots: root=0x200, child=0x210, grand=0x220, val=0x230
        # OBJECT_ATTRIBUTES slots: root=0x240, child=0x270, grand=0x2A0
        # Handles: hRoot=0x300, hChild=0x308, hGrand=0x310, hEv=0x318
        # IOSB slots: iosb1=0x340, iosb2=0x350, iosb3=0x360, iosb4=0x370
        # Output flags: apc_hits=0x400 (u32), apc_ctx_seen=0x408 (u64), disp=0x410 (u32), val_data=0x418 (u32=0x12345678)
        struct.pack_into("<I", data, 0x418, 0x12345678)
        # Timeout for ZwWaitForSingleObject: -500ms = -5000000 (100ns units) at 0x420
        struct.pack_into("<q", data, 0x420, -5000000)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # APC routine: (ApcContext, IoStatusBlock, Reserved)
            a.label("cb_apc")
            a.lea_reg_rva(RAX, DATA_RVA + 0x400)
            a.emit(b"\xFF\x00")
            a.lea_reg_rva(RAX, DATA_RVA + 0x408)
            a.emit(b"\x48\x89\x08")  # [0x408] = rcx (ApcContext)
            a.ret()

            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.sub_rsp(0x60)

            _emit_init_us(a, DATA_RVA + 0x200, DATA_RVA + 0x000, len(k_root) * 2)
            _emit_init_us(a, DATA_RVA + 0x210, DATA_RVA + 0x100, len(k_child) * 2)
            _emit_init_us(a, DATA_RVA + 0x220, DATA_RVA + 0x140, len(k_grand) * 2)
            _emit_init_us(a, DATA_RVA + 0x230, DATA_RVA + 0x180, len(v_name) * 2)

            # Create root key -> hRoot (0x300)
            _emit_init_oa(a, DATA_RVA + 0x240, None, DATA_RVA + 0x200)
            a.lea_reg_rva(RCX, DATA_RVA + 0x300)
            a.mov_reg_imm64(RDX, 0x000F003F)  # KEY_ALL_ACCESS
            a.lea_reg_rva(R8, DATA_RVA + 0x240)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x20, RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x410); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateKey"])
            _expect_eax(a, 0, 0xE301, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x300); a.mov_reg_reg(R12, RAX)  # R12 = hRoot

            # Create notification event -> hEv (0x318)
            a.lea_reg_rva(RCX, DATA_RVA + 0x318)
            a.mov_reg_imm64(RDX, 0x001F0003)  # EVENT_ALL_ACCESS
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0)            # NotificationEvent
            a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwCreateEvent"])
            _expect_eax(a, 0, 0xE302, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x318); a.mov_reg_reg(R13, RAX)  # R13 = hEv

            # Helper lambda for calling ZwNotifyChangeKey
            def notify(key_reg, ev_reg, apc_lbl, apc_ctx, iosb_rva, flt, watch_tree, async_flag):
                if key_reg is None:
                    a.xor_reg_reg(RCX)
                else:
                    a.mov_reg_reg(RCX, key_reg)
                if ev_reg is None:
                    a.xor_reg_reg(RDX)
                else:
                    a.mov_reg_reg(RDX, ev_reg)
                if apc_lbl is None:
                    a.xor_reg_reg(R8); a.xor_reg_reg(R9)
                else:
                    a.lea_reg_label(R8, apc_lbl)
                    a.mov_reg_imm64(R9, apc_ctx)
                if iosb_rva is None:
                    a.mov_reg_imm64(RAX, 0)
                else:
                    a.lea_reg_rva(RAX, iosb_rva)
                a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, flt); a.mov_rsp_off_reg(0x28, RAX)
                a.mov_reg_imm64(RAX, watch_tree); a.mov_rsp_off_reg(0x30, RAX)
                a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x38, RAX)
                a.mov_rsp_off_reg(0x40, RAX)
                a.mov_reg_imm64(RAX, async_flag); a.mov_rsp_off_reg(0x48, RAX)
                a.call_iat(iat["ZwNotifyChangeKey"])

            # 1) Invalid handle -> 0xC0000008
            notify(None, None, None, 0, DATA_RVA + 0x340, 4, 0, 1)
            _expect_eax(a, 0xC0000008, 0xE303, "epilog")

            # 2) Null IOSB -> 0xC000000D
            notify(R12, None, None, 0, None, 4, 0, 1)
            _expect_eax(a, 0xC000000D, 0xE304, "epilog")

            # 3) Zero filter -> 0xC000000D
            notify(R12, None, None, 0, DATA_RVA + 0x340, 0, 0, 1)
            _expect_eax(a, 0xC000000D, 0xE305, "epilog")

            # 4) Async watch on hRoot for value change (filter=4) with Event + APC -> 0x103
            a.lea_reg_rva(RAX, DATA_RVA + 0x340)
            a.emit(b"\xC7\x00\x03\x01\x00\x00")  # pre-fill IOSB.Status = 0x103
            notify(R12, R13, "cb_apc", 0xCAFEBABE, DATA_RVA + 0x340, 4, 0, 1)
            _expect_eax(a, 0x103, 0xE306, "epilog")

            # Mutate value on hRoot -> completes iosb1 (0), signals hEv, queues APC
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x230)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)  # REG_DWORD
            a.lea_reg_rva(RAX, DATA_RVA + 0x418); a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            _expect_eax(a, 0, 0xE307, "epilog")

            # Wait on hEv (alertable=TRUE) -> delivers APC and confirms Event signaled
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 1)
            a.lea_reg_rva(R8, DATA_RVA + 0x420)
            a.call_iat(iat["ZwWaitForSingleObject"])
            _expect_eax(a, 0, 0xE308, "epilog")

            # 5) WatchTree=0, REG_NOTIFY_CHANGE_NAME (1) -> direct child ZwCreateKey triggers iosb2 (0)
            a.lea_reg_rva(RAX, DATA_RVA + 0x350)
            a.emit(b"\xC7\x00\x03\x01\x00\x00")
            notify(R12, None, None, 0, DATA_RVA + 0x350, 1, 0, 1)
            _expect_eax(a, 0x103, 0xE309, "epilog")

            _emit_init_oa(a, DATA_RVA + 0x270, R12, DATA_RVA + 0x210)
            a.lea_reg_rva(RCX, DATA_RVA + 0x308)
            a.mov_reg_imm64(RDX, 0x000F003F)
            a.lea_reg_rva(R8, DATA_RVA + 0x270)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x20, RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x410); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateKey"])
            _expect_eax(a, 0, 0xE30A, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); a.mov_reg_reg(R14, RAX)  # R14 = hChild

            # 6) WatchTree=1, filter=4 -> grandchild ZwSetValueKey triggers iosb3 (0)
            a.lea_reg_rva(RAX, DATA_RVA + 0x360)
            a.emit(b"\xC7\x00\x03\x01\x00\x00")
            notify(R12, None, None, 0, DATA_RVA + 0x360, 4, 1, 1)
            _expect_eax(a, 0x103, 0xE30B, "epilog")

            _emit_init_oa(a, DATA_RVA + 0x2A0, R14, DATA_RVA + 0x220)
            a.lea_reg_rva(RCX, DATA_RVA + 0x310)
            a.mov_reg_imm64(RDX, 0x000F003F)
            a.lea_reg_rva(R8, DATA_RVA + 0x2A0)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x20, RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x410); a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwCreateKey"])
            _expect_eax(a, 0, 0xE30C, "epilog")

            a.mov_rax_rva64(DATA_RVA + 0x310); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x230)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, DATA_RVA + 0x418); a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            _expect_eax(a, 0, 0xE30D, "epilog")

            # 7) Pending watch on hRoot -> ZwClose(hRoot) completes iosb4 with 0x10B (STATUS_NOTIFY_CLEANUP)
            a.lea_reg_rva(RAX, DATA_RVA + 0x370)
            a.emit(b"\xC7\x00\x03\x01\x00\x00")
            notify(R12, None, None, 0, DATA_RVA + 0x370, 4, 0, 1)
            _expect_eax(a, 0x103, 0xE30E, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ZwClose"])
            _expect_eax(a, 0, 0xE30F, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            iosb_path = tdp / "iosb.bin"
            apc_path = tdp / "apc.bin"
            replay = tdp / "replay.json"
            replay.write_text(json.dumps([
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x340, "size": 0x40, "out_file": str(iosb_path)},
                {"op": "dump_mem", "addr": DRV_BASE + DATA_RVA + 0x400, "size": 0x10, "out_file": str(apc_path)},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(
                tdp,
                build_multi_dll_sys(imports, build, bytes(data)),
                extra_args=["--replay-ioctl", str(replay)],
                driver_name="reg_notify.sys",
                timeout_sec=45,
            )
            self._assert_clean_entry(cp, summary)
            iosb_raw = iosb_path.read_bytes()
            st1, st2, st3, st4 = (
                struct.unpack_from("<I", iosb_raw, 0x00)[0],
                struct.unpack_from("<I", iosb_raw, 0x10)[0],
                struct.unpack_from("<I", iosb_raw, 0x20)[0],
                struct.unpack_from("<I", iosb_raw, 0x30)[0],
            )
            self.assertEqual(st1, 0, f"iosb1={st1:#x}\n{cp.stdout[-2000:]}")
            self.assertEqual(st2, 0, f"iosb2={st2:#x}\n{cp.stdout[-2000:]}")
            self.assertEqual(st3, 0, f"iosb3={st3:#x}\n{cp.stdout[-2000:]}")
            self.assertEqual(st4, 0x10B, f"iosb4={st4:#x}\n{cp.stdout[-2000:]}")

            apc_hits, _pad, apc_ctx = struct.unpack("<IIQ", apc_path.read_bytes())
            self.assertEqual(apc_hits, 1, f"apc_hits={apc_hits}\n{cp.stdout[-2000:]}")
            self.assertEqual(apc_ctx, 0xCAFEBABE, f"apc_ctx={apc_ctx:#x}")


if __name__ == "__main__":
    unittest.main()
