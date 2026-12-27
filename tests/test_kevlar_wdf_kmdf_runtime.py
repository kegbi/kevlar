#!/usr/bin/env python3
"""Integration tests for Iteration 7 KMDF/WDF runtime support (wdfldr.sys + WdfFunctions)."""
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


def _call_wdf(a: Asm64, table_ptr_rva: int, index_name: str) -> None:
    slot = WDF[index_name]
    a.mov_rax_rva64(table_ptr_rva)                          # mov rax, [WdfFunctions_01015]
    a.emit(b"\x48\x8B\x80" + struct.pack("<I", slot * 8))   # mov rax, [rax + slot*8]
    a.call_rax()


def _expect_eax(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_ok_{fail_code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _pack_bind_info(buf: bytearray, off: int, comp_rva: int, func_count: int, table_rva: int) -> None:
    # Base address fixed up in guest via reloc-free helper: write Component/FuncTable at runtime in asm.
    struct.pack_into("<IIQIIIIQQ", buf, off, 0x30, 0, 0, 1, 15, 0, func_count, 0, 0)


def _emit_init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))          # word [rax], byte_len
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))  # word [rax+2], byte_len+2
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")                                    # mov [rax+8], r10


def _emit_bind_wdf(a: Asm64, iat: dict[str, int], drv_reg: int, reg_reg: int,
                   bind_info_rva: int, comp_rva: int, table_rva: int, globals_out_rva: int,
                   func_count: int = 444, use_caller_table: bool = True) -> None:
    a.lea_reg_rva(RAX, bind_info_rva)
    a.lea_reg_rva(R10, comp_rva)
    a.emit(b"\x4C\x89\x50\x08")  # Component
    a.emit(b"\xC7\x40\x1C" + struct.pack("<I", func_count))
    if use_caller_table:
        a.lea_reg_rva(R10, table_rva)
        a.emit(b"\x4C\x89\x50\x20")  # FuncTable
    else:
        a.emit(b"\x48\xC7\x40\x20\x00\x00\x00\x00")
    a.mov_reg_reg(RCX, drv_reg)
    a.mov_reg_reg(RDX, reg_reg)
    a.lea_reg_rva(R8, bind_info_rva)
    a.lea_reg_rva(R9, globals_out_rva)
    a.call_iat(iat["wdfldr.sys!WdfVersionBind"])


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarWdfKmdfRuntime(KevlarTestBase):
    def _assert_clean_entry(self, cp, summary: dict) -> None:
        self.assertEqual(int(summary["driver_entry_status"], 16), 0,
                         json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:])

    def test_wdf_version_bind_unimpl_slot_and_framework_table(self) -> None:
        imports = [("wdfldr.sys", [
            "WdfVersionBind", "WdfVersionUnbind", "WdfVersionBindClass",
            "WdfVersionUnbindClass", "WdfLdrQueryInterface",
        ])]
        data = bytearray(DATA_SIZE)
        _pack_bind_info(data, 0x000, 0, 444, 0)
        _pack_bind_info(data, 0x040, 0, 0, 0)
        comp = "Kdf01015".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(comp)] = comp
        # WdfFunctions caller table at 0x1000 (460 * 8 = 0xE60 bytes)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.sub_rsp(0x50)
            a.mov_reg_reg(R12, RCX); a.mov_reg_reg(R13, RDX)

            # 1a. Caller-supplied 460-slot table bind.
            _emit_bind_wdf(a, iat, R12, R13, DATA_RVA + 0x000, DATA_RVA + 0x080, DATA_RVA + 0x1000, DATA_RVA + 0x2000, 444, True)
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x2000); a.fail_if_zero(2, "epilog"); a.mov_reg_reg(R14, RAX)

            # 1b. Unimplemented slot returns STATUS_NOT_IMPLEMENTED (0xC0000002) without crashing.
            a.mov_reg_reg(RCX, R14)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfChildListCreateTableIndex")
            _expect_eax(a, 0xC0000002, 0xC0000F03, "epilog")

            # 1c. Framework-supplied table pointer when BindInfo->FuncTable == 0.
            _emit_bind_wdf(a, iat, R12, R13, DATA_RVA + 0x040, DATA_RVA + 0x080, 0, DATA_RVA + 0x2008, 0, False)
            a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_rva(RAX, DATA_RVA + 0x040)
            a.emit(b"\x48\x8B\x40\x20")  # mov rax, [rax+0x20] (FuncTable)
            a.fail_if_zero(5, "epilog")

            # 1d. Class bind/unbind & query interface.
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.mov_reg_reg(RDX, R14); a.xor_reg_reg(R8)
            a.call_iat(iat["wdfldr.sys!WdfVersionBindClass"]); a.fail_if_nonzero_eax(6, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x000); a.mov_reg_reg(RDX, R14); a.xor_reg_reg(R8)
            a.call_iat(iat["wdfldr.sys!WdfVersionUnbindClass"]); a.fail_if_nonzero_eax(7, "epilog")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["wdfldr.sys!WdfLdrQueryInterface"])
            _expect_eax(a, 0xC00000BB, 0xC0000F08, "epilog")

            # 1e. Unbind both.
            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x000); a.mov_reg_reg(R8, R14)
            a.call_iat(iat["wdfldr.sys!WdfVersionUnbind"]); a.fail_if_nonzero_eax(9, "epilog")
            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.mov_rax_rva64(DATA_RVA + 0x2008); a.mov_reg_reg(R8, RAX)
            a.call_iat(iat["wdfldr.sys!WdfVersionUnbind"]); a.fail_if_nonzero_eax(10, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return TEXT_RVA

        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), build_multi_dll_sys(imports, build, bytes(data)), driver_name="wdf_bind.sys", timeout_sec=30)
            self._assert_clean_entry(cp, summary)

    def test_driver_context_control_device_queue_ioctl_device_add_and_unload(self) -> None:
        imports = [
            ("wdfldr.sys", ["WdfVersionBind", "WdfVersionUnbind"]),
            ("ntoskrnl.exe", ["DbgPrint"]),
        ]
        data = bytearray(DATA_SIZE)
        _pack_bind_info(data, 0x000, 0, 444, 0)
        comp = "Kdf01015".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(comp)] = comp
        dev_name = "\\Device\\KevlarWdfTest".encode("utf-16le") + b"\x00\x00"
        sym_name = "\\DosDevices\\KevlarWdfTest".encode("utf-16le") + b"\x00\x00"
        data[0x100 : 0x100 + len(dev_name)] = dev_name
        data[0x180 : 0x180 + len(sym_name)] = sym_name
        ctx_name = b"DRV_CTX\x00"
        data[0x200 : 0x200 + len(ctx_name)] = ctx_name
        # WDF_OBJECT_CONTEXT_TYPE_INFO_X64 at 0x240
        struct.pack_into("<IIQQQQ", data, 0x240, 0x28, 0, 0, 0x20, 0, 0)
        # WDF_OBJECT_ATTRIBUTES_X64 at 0x280
        struct.pack_into("<IIQQIIQQQ", data, 0x280, 0x38, 0, 0, 0, 0, 0, 0, 0, 0)
        # WDF_DRIVER_CONFIG_X64 at 0x2C0
        struct.pack_into("<IIQQII", data, 0x2C0, 0x20, 0, 0, 0, 0, 0x54444657)
        # WDF_IO_QUEUE_CONFIG_X64 at 0x300 (Sequential=1, DefaultQueue=1)
        struct.pack_into("<IIIBB2xQQQQQQQQ", data, 0x300, 0x58, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        # Counters at 0x400: [0]=device_add, [4]=unload, [8]=cleanup, [12]=destroy, [16]=ioctl_hits
        # Handles: globals=0x500, driver=0x508, dev_init=0x510, dev=0x518, queue=0x520, dev2=0x528
        # WdfFunctions table at 0x1000

        def build(a: Asm64, iat: dict[str, int]) -> int:
            # --- EvtCleanupCallback(Object) ---
            a.label("cb_cleanup")
            a.lea_reg_rva(RAX, DATA_RVA + 0x408)
            a.emit(b"\xFF\x00")  # inc dword [rax]
            a.ret()

            # --- EvtDestroyCallback(Object) ---
            a.label("cb_destroy")
            a.lea_reg_rva(RAX, DATA_RVA + 0x40C)
            a.emit(b"\xFF\x00")
            a.ret()

            # --- EvtDriverUnload(WdfDriver) ---
            a.label("cb_unload")
            a.lea_reg_rva(RAX, DATA_RVA + 0x404)
            a.emit(b"\xFF\x00")
            a.ret()

            # --- EvtDriverDeviceAdd(WdfDriver, WdfDeviceInit) ---
            a.label("cb_dev_add")
            a.push_reg(R12); a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RDX)
            a.mov_rva64_rax(DATA_RVA + 0x540)
            a.lea_reg_rva(RAX, DATA_RVA + 0x400)
            a.emit(b"\xFF\x00")  # inc device_add count
            a.lea_reg_rva(RAX, DATA_RVA + 0x550)
            a.emit(b"\x4C\x89\x20")  # mov [rax], r12
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, DATA_RVA + 0x550)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, DATA_RVA + 0x528)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateTableIndex")
            a.add_rsp(0x38); a.pop_reg(R12); a.ret()

            # --- EvtIoDeviceControl(Queue, Request, OutLen, InLen, IoctlCode) ---
            a.label("cb_ioctl")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RDX)  # Request
            a.lea_reg_rva(RAX, DATA_RVA + 0x410)
            a.emit(b"\xFF\x00")      # inc ioctl_hits
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 8)
            a.lea_reg_rva(R9, DATA_RVA + 0x560)
            a.lea_reg_rva(RAX, DATA_RVA + 0x568); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestRetrieveInputBufferTableIndex")
            a.test_rax_rax(); a.jnz("ioctl_fail")
            a.mov_rax_rva64(DATA_RVA + 0x560); a.mov_reg_reg(R13, RAX)

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 8)
            a.lea_reg_rva(R9, DATA_RVA + 0x570)
            a.lea_reg_rva(RAX, DATA_RVA + 0x578); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestRetrieveOutputBufferTableIndex")
            a.test_rax_rax(); a.jnz("ioctl_fail")
            a.mov_rax_rva64(DATA_RVA + 0x570); a.mov_reg_reg(R14, RAX)

            # XOR 8 bytes with 0x5A
            a.emit(b"\x49\x8B\x45\x00")                                      # mov rax, [r13]
            a.emit(b"\x49\xBA" + struct.pack("<Q", 0x5A5A5A5A5A5A5A5A))      # mov r10, 0x5A..5A
            a.emit(b"\x4C\x31\xD0")                                          # xor rax, r10
            a.emit(b"\x49\x89\x06")                                          # mov [r14], rax

            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestCompleteWithInformationTableIndex")
            a.jmp_label("ioctl_done")
            a.label("ioctl_fail")
            a.mov_reg_reg(R8, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x500); a.mov_reg_reg(RCX, RAX)
            a.mov_reg_reg(RDX, R12)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRequestCompleteTableIndex")
            a.label("ioctl_done")
            a.add_rsp(0x40); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()

            # --- DriverEntry ---
            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.sub_rsp(0x58)
            a.mov_reg_reg(R12, RCX); a.mov_reg_reg(R13, RDX)
            _emit_bind_wdf(a, iat, R12, R13, DATA_RVA + 0x000, DATA_RVA + 0x080, DATA_RVA + 0x1000, DATA_RVA + 0x500, 444, True)
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x500); a.fail_if_zero(2, "epilog"); a.mov_reg_reg(R14, RAX)

            # Setup context info & attributes
            a.lea_reg_rva(RAX, DATA_RVA + 0x240)
            a.lea_reg_rva(R10, DATA_RVA + 0x200); a.emit(b"\x4C\x89\x50\x08")
            a.emit(b"\x48\x89\x40\x18")  # UniqueType = self
            a.lea_reg_rva(RAX, DATA_RVA + 0x280)
            a.lea_reg_label(R10, "cb_cleanup"); a.emit(b"\x4C\x89\x50\x08")
            a.lea_reg_label(R10, "cb_destroy"); a.emit(b"\x4C\x89\x50\x10")
            a.lea_reg_rva(R10, DATA_RVA + 0x240); a.emit(b"\x4C\x89\x50\x30")

            # Setup driver config
            a.lea_reg_rva(RAX, DATA_RVA + 0x2C0)
            a.lea_reg_label(R10, "cb_dev_add"); a.emit(b"\x4C\x89\x50\x08")
            a.lea_reg_label(R10, "cb_unload"); a.emit(b"\x4C\x89\x50\x10")

            # WdfDriverCreate(Globals, DrvObj, RegPath, &Attrs, &Cfg, &WdfDriver)
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R12); a.mov_reg_reg(R8, R13)
            a.lea_reg_rva(R9, DATA_RVA + 0x280)
            a.lea_reg_rva(RAX, DATA_RVA + 0x2C0); a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x508); a.mov_rsp_off_reg(0x28, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverCreateTableIndex")
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x508); a.fail_if_zero(4, "epilog"); a.mov_reg_reg(R15, RAX)

            # Verify typed context round-trip + WdfObjectContextGetObject
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15); a.lea_reg_rva(R8, DATA_RVA + 0x240)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfObjectGetTypedContextWorkerTableIndex")
            a.fail_if_zero(5, "epilog")
            a.mov_reg_imm64(R10, 0x1122334455667788)
            a.emit(b"\x4C\x89\x10")  # mov [rax], r10
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfObjectContextGetObjectTableIndex")
            a.cmp_rax_reg(R15); a.jz("ctx_obj_ok"); a.mov_reg_imm64(RAX, 0xC0000F06); a.jmp_label("epilog"); a.label("ctx_obj_ok")
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15); a.lea_reg_rva(R8, DATA_RVA + 0x240)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfObjectGetTypedContextWorkerTableIndex")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(R10, 0x1122334455667788)
            a.cmp_rax_reg(R10); a.jz("ctx_val_ok"); a.mov_reg_imm64(RAX, 0xC0000F07); a.jmp_label("epilog"); a.label("ctx_val_ok")

            # Verify WdfDriverWdmGetDriverObject & WdfDriverGetRegistryPath
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverWdmGetDriverObjectTableIndex")
            a.cmp_rax_reg(R12); a.jz("drv_ok"); a.mov_reg_imm64(RAX, 0xC0000F08); a.jmp_label("epilog"); a.label("drv_ok")
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverGetRegistryPathTableIndex")
            a.fail_if_zero(9, "epilog")

            # Control device lifecycle
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15); a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfControlDeviceInitAllocateTableIndex")
            a.fail_if_zero(10, "epilog"); a.mov_rva64_rax(DATA_RVA + 0x510)

            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, RAX); a.mov_reg_imm64(R8, 2)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitSetIoTypeTableIndex")

            _emit_init_us(a, DATA_RVA + 0x380, DATA_RVA + 0x100, len(dev_name) - 2)
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x510); a.mov_reg_reg(RDX, RAX); a.lea_reg_rva(R8, DATA_RVA + 0x380)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceInitAssignNameTableIndex")
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x510); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x518)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateTableIndex")
            a.fail_if_nonzero_eax(12, "epilog")

            _emit_init_us(a, DATA_RVA + 0x390, DATA_RVA + 0x180, len(sym_name) - 2)
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x518); a.mov_reg_reg(RDX, RAX); a.lea_reg_rva(R8, DATA_RVA + 0x390)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDeviceCreateSymbolicLinkTableIndex")
            a.fail_if_nonzero_eax(13, "epilog")

            # Create default sequential queue with EvtIoDeviceControl
            a.lea_reg_rva(RAX, DATA_RVA + 0x300)
            a.lea_reg_label(R10, "cb_ioctl"); a.emit(b"\x4C\x89\x50\x28")  # EvtIoDeviceControl
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x518); a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x300); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x520); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfIoQueueCreateTableIndex")
            a.fail_if_nonzero_eax(14, "epilog")

            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x518); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfControlFinishInitializingTableIndex")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            dump_path = tdp / "counters.bin"
            replay = tdp / "replay.json"
            replay.write_text(json.dumps([
                {"op": "fire_wdf_device_add", "pdo": 0},
                {"op": "ioctl", "ioctl": 0x222000, "in_hex": "0102030405060708", "out_len": 8},
                {"op": "unload"},
                {"op": "dump_mem", "addr": 0xFFFFF80100000000 + DATA_RVA + 0x400, "size": 20, "out_file": str(dump_path)},
            ]), encoding="utf-8")
            cp, summary = self.run_kevlar(
                tdp, build_multi_dll_sys(imports, build, bytes(data)),
                extra_args=["--replay-ioctl", str(replay)], driver_name="wdf_drv.sys", timeout_sec=45)
            self._assert_clean_entry(cp, summary)
            self.assertTrue(dump_path.is_file(), cp.stdout[-2500:])
            dev_add, unload_cnt, cleanup_cnt, destroy_cnt, ioctl_hits = struct.unpack("<5I", dump_path.read_bytes())
            self.assertEqual(dev_add, 1, f"dev_add={dev_add}\n{cp.stdout[-2000:]}")
            self.assertEqual(unload_cnt, 1, f"unload={unload_cnt}\n{cp.stdout[-2000:]}")
            self.assertGreaterEqual(cleanup_cnt, 1, f"cleanup={cleanup_cnt}")
            self.assertGreaterEqual(destroy_cnt, 1, f"destroy={destroy_cnt}")
            self.assertEqual(ioctl_hits, 1, f"ioctl_hits={ioctl_hits}")
            recs = summary.get("ioctl_replay_results", [])
            ioctl_rec = next((r for r in recs if r.get("op") == "ioctl"), None)
            self.assertIsNotNone(ioctl_rec, json.dumps(recs, indent=2))
            self.assertEqual(int(ioctl_rec["status"], 16), 0, json.dumps(ioctl_rec))
            self.assertEqual(ioctl_rec.get("output_head_hex", "").lower(), "5b58595e5f5c5d52", json.dumps(ioctl_rec))
            add_rec = next((r for r in recs if r.get("op") == "fire_wdf_device_add"), None)
            self.assertIsNotNone(add_rec)
            self.assertEqual(int(add_rec["status"], 16), 0)

    def test_util_sync_timer_dpc_workitem_and_registry(self) -> None:
        imports = [("wdfldr.sys", ["WdfVersionBind", "WdfVersionUnbind"])]
        data = bytearray(DATA_SIZE)
        _pack_bind_info(data, 0x000, 0, 444, 0)
        comp = "Kdf01015".encode("utf-16le") + b"\x00\x00"
        data[0x080 : 0x080 + len(comp)] = comp
        str_lit = "KevlarWdf".encode("utf-16le") + b"\x00\x00"
        val_name = "TestUlong".encode("utf-16le") + b"\x00\x00"
        data[0x100 : 0x100 + len(str_lit)] = str_lit
        data[0x140 : 0x140 + len(val_name)] = val_name
        data[0x180:0x190] = b"0123456789ABCDEF"
        struct.pack_into("<IIQQII", data, 0x200, 0x20, 0, 0, 0, 0, 0x54444657)
        # Timer/DPC/WorkItem configs at 0x240, 0x270, 0x2A0
        struct.pack_into("<IIQIB", data, 0x240, 0x20, 0, 0, 0, 1)
        struct.pack_into("<IIQB", data, 0x270, 0x18, 0, 0, 1)
        struct.pack_into("<IIQB", data, 0x2A0, 0x18, 0, 0, 1)
        # WdfFunctions at 0x1000, outputs at 0x600..

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("cb_dpc")
            a.lea_reg_rva(RAX, DATA_RVA + 0x700); a.emit(b"\xFF\x00"); a.ret()
            a.label("cb_wi")
            a.lea_reg_rva(RAX, DATA_RVA + 0x704); a.emit(b"\xFF\x00"); a.ret()
            a.label("cb_timer")
            a.lea_reg_rva(RAX, DATA_RVA + 0x708); a.emit(b"\xFF\x00"); a.ret()

            entry = a.label("entry")
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.sub_rsp(0x58)
            a.mov_reg_reg(R12, RCX); a.mov_reg_reg(R13, RDX)
            _emit_bind_wdf(a, iat, R12, R13, DATA_RVA + 0x000, DATA_RVA + 0x080, DATA_RVA + 0x1000, DATA_RVA + 0x600, 444, True)
            a.fail_if_nonzero_eax(1, "epilog"); a.mov_rax_rva64(DATA_RVA + 0x600); a.mov_reg_reg(R14, RAX)

            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R12); a.mov_reg_reg(R8, R13); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x200); a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x608); a.mov_rsp_off_reg(0x28, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverCreateTableIndex"); a.fail_if_nonzero_eax(2, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x608); a.mov_reg_reg(R15, RAX)

            # SpinLock & WaitLock
            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x610)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfSpinLockCreateTableIndex"); a.fail_if_nonzero_eax(3, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x610); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfSpinLockAcquireTableIndex")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x610); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfSpinLockReleaseTableIndex")

            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x618)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWaitLockCreateTableIndex"); a.fail_if_nonzero_eax(4, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x618); a.mov_reg_reg(RDX, RAX); a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWaitLockAcquireTableIndex"); a.fail_if_nonzero_eax(5, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x618); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWaitLockReleaseTableIndex")

            # Memory create / copy from / copy to
            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 0x544D454D)
            a.mov_reg_imm64(RAX, 16); a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x620); a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x628); a.mov_rsp_off_reg(0x30, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfMemoryCreateTableIndex"); a.fail_if_nonzero_eax(6, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x620); a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x180)
            a.mov_reg_imm64(RAX, 16); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfMemoryCopyFromBufferTableIndex"); a.fail_if_nonzero_eax(7, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x620); a.mov_reg_reg(RDX, RAX)
            a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x680)
            a.mov_reg_imm64(RAX, 16); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfMemoryCopyToBufferTableIndex"); a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x680); a.mov_reg_imm64(R10, int.from_bytes(b"01234567", "little"))
            a.cmp_rax_reg(R10); a.jz("mem_ok"); a.mov_reg_imm64(RAX, 0xC0000F09); a.jmp_label("epilog"); a.label("mem_ok")

            # String & Collection
            _emit_init_us(a, DATA_RVA + 0x300, DATA_RVA + 0x100, len(str_lit) - 2)
            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x300); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x630)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfStringCreateTableIndex"); a.fail_if_nonzero_eax(10, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x630); a.mov_reg_reg(RDX, RAX); a.lea_reg_rva(R8, DATA_RVA + 0x6A0)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfStringGetUnicodeStringTableIndex")

            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x638)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfCollectionCreateTableIndex"); a.fail_if_nonzero_eax(11, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x638); a.mov_reg_reg(RDX, RAX)
            a.mov_rax_rva64(DATA_RVA + 0x630); a.mov_reg_reg(R8, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfCollectionAddTableIndex"); a.fail_if_nonzero_eax(12, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x638); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfCollectionGetCountTableIndex"); _expect_eax(a, 1, 0xC0000F0D, "epilog")

            # Registry round-trip
            a.mov_reg_reg(RCX, R14); a.mov_reg_reg(RDX, R15); a.mov_reg_imm64(R8, 0xF003F); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0x640); a.mov_rsp_off_reg(0x20, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDriverOpenParametersRegistryKeyTableIndex"); a.fail_if_nonzero_eax(14, "epilog")
            _emit_init_us(a, DATA_RVA + 0x310, DATA_RVA + 0x140, len(val_name) - 2)
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x640); a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x310); a.mov_reg_imm64(R9, 0xCAFE1234)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRegistryAssignULongTableIndex"); a.fail_if_nonzero_eax(15, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x640); a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(R8, DATA_RVA + 0x310); a.lea_reg_rva(R9, DATA_RVA + 0x6B0)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRegistryQueryULongTableIndex"); a.fail_if_nonzero_eax(16, "epilog")
            a.lea_reg_rva(RAX, DATA_RVA + 0x6B0); a.emit(b"\x8B\x00"); _expect_eax(a, 0xCAFE1234, 0xC0000F11, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x640); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfRegistryCloseTableIndex")

            # Timer / DPC / WorkItem
            a.lea_reg_rva(RAX, DATA_RVA + 0x240); a.lea_reg_label(R10, "cb_timer"); a.emit(b"\x4C\x89\x50\x08")
            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x240); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x648)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfTimerCreateTableIndex"); a.fail_if_nonzero_eax(18, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x648); a.mov_reg_reg(RDX, RAX); a.xor_reg_reg(R8)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfTimerStopTableIndex")

            a.lea_reg_rva(RAX, DATA_RVA + 0x270); a.lea_reg_label(R10, "cb_dpc"); a.emit(b"\x4C\x89\x50\x08")
            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x270); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x650)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDpcCreateTableIndex"); a.fail_if_nonzero_eax(19, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x650); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfDpcEnqueueTableIndex")

            a.lea_reg_rva(RAX, DATA_RVA + 0x2A0); a.lea_reg_label(R10, "cb_wi"); a.emit(b"\x4C\x89\x50\x08")
            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x2A0); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x658)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWorkItemCreateTableIndex"); a.fail_if_nonzero_eax(20, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x658); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWorkItemEnqueueTableIndex")
            a.mov_reg_reg(RCX, R14); a.mov_rax_rva64(DATA_RVA + 0x658); a.mov_reg_reg(RDX, RAX)
            _call_wdf(a, DATA_RVA + 0x1000, "WdfWorkItemFlushTableIndex")

            # Unbind
            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x000); a.mov_reg_reg(R8, R14)
            _call_wdf_or_unbind = iat["wdfldr.sys!WdfVersionUnbind"]
            a.call_iat(_call_wdf_or_unbind); a.fail_if_nonzero_eax(21, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry

        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), build_multi_dll_sys(imports, build, bytes(data)), driver_name="wdf_util.sys", timeout_sec=45)
            self._assert_clean_entry(cp, summary)


if __name__ == "__main__":
    unittest.main()
