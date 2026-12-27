#!/usr/bin/env python3
"""Regression tests for large SCOPE_TABLE SEH dispatch, Silo/UnicodePrefix APIs,
FltMgr SD/InstanceInfo/ECP APIs, WDM/WHEA/HID minidriver APIs, and WmiQueryTraceInformation."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R12, R13, Asm64, KevlarTestBase
    from .test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R10, R12, R13, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_wdf_kmdf_runtime import build_multi_dll_sys  # type: ignore[no-redef]

DATA_RVA, DATA_SIZE = 0x6000, 0x4000


def _put_wstr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("utf-16le") + b"\x00\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 2


def _init_us(a: Asm64, us_rva: int, str_rva: int, byte_len: int) -> None:
    a.lea_reg_rva(RAX, us_rva)
    a.emit(b"\x66\xC7\x00" + struct.pack("<H", byte_len))
    a.emit(b"\x66\xC7\x40\x02" + struct.pack("<H", byte_len + 2))
    a.emit(b"\xC7\x40\x04\x00\x00\x00\x00")
    a.lea_reg_rva(R10, str_rva)
    a.emit(b"\x4C\x89\x50\x08")


def _expect_eax(a: Asm64, expected: int, code: int, epilog: str) -> None:
    ok = f"_ok_{code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _expect_rax_eq(a: Asm64, other: int, code: int, epilog: str) -> None:
    ok = f"_eq_{code}_{len(a.buf)}"
    a.cmp_rax_reg(other)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000F00 + code)
    a.jmp_label(epilog)
    a.label(ok)


def _store_rva64_imm(a: Asm64, rva: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rva64_rax(rva)


def _store_rva64_lbl(a: Asm64, rva: int, lbl: str) -> None:
    a.lea_reg_label(RAX, lbl)
    a.mov_rva64_rax(rva)


def _store_rva64_reg(a: Asm64, rva: int, reg: int) -> None:
    a.lea_reg_rva(R10, rva)
    a.emit(bytes([0x49 | (0x04 if reg >= 8 else 0), 0x89, ((reg & 7) << 3) | 0x02]))


def _rsp_imm(a: Asm64, disp: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rsp_off_reg(disp, RAX)


def _rsp_ptr(a: Asm64, disp: int, rva: int) -> None:
    a.lea_reg_rva(RAX, rva)
    a.mov_rsp_off_reg(disp, RAX)


def _load_reg_from_rva(a: Asm64, reg: int, rva: int) -> None:
    a.mov_rax_rva64(rva)
    a.mov_reg_reg(reg, RAX)


def _load_edx_dword(a: Asm64, rva: int) -> None:
    a.lea_reg_rva(R10, rva)
    a.emit(b"\x41\x8B\x12")


def _build_large_seh_sys() -> bytes:
    """PE64 .sys with 350 SCOPE_TABLE entries: __finally at #320, __except at #321."""
    rdata_size, data_rva = 0x3000, 0x5000
    rdata = bytearray(rdata_size)
    rdata[0x30:0x3D] = b"ntoskrnl.exe\x00"
    fn = b"__C_specific_handler\x00"
    struct.pack_into("<H", rdata, 0xB0, 0)
    rdata[0xB2 : 0xB2 + len(fn)] = fn
    struct.pack_into("<Q", rdata, 0x50, 0x20B0)
    struct.pack_into("<Q", rdata, 0x80, 0x20B0)
    struct.pack_into("<IIIII", rdata, 0, 0x2050, 0, 0, 0x2030, 0x2080)

    a = Asm64(base_rva=0x1000)
    thunk_rva = a.label("csh_thunk")
    a.emit(b"\xFF\x25" + struct.pack("<i", 0x2080 - (a.rva + 6)))

    fin_rva = a.label("finally_funclet")
    a.mov_rax_rva64(data_rva)
    a.emit(b"\x48\x83\xC8\x11")
    a.mov_rva64_rax(data_rva)
    a.ret()

    entry_rva = a.label("entry")
    a.sub_rsp(0x28)
    try_start = a.label("try_start")
    a.xor_reg_reg(RAX)
    a.xor_reg_reg(RDX)
    a.xor_reg_reg(RBX)
    a.emit(b"\x48\xF7\xF3")  # div rbx -> STATUS_INTEGER_DIVIDE_BY_ZERO
    a.mov_reg_imm64(RAX, 0xC0000F01)
    a.jmp_label("epilog")
    try_end = a.label("try_end")

    exc_rva = a.label("except_target")
    a.mov_rax_rva64(data_rva)
    _expect_eax(a, 0x11, 2, "epilog")
    a.xor_reg_reg(RAX)
    a.label("epilog")
    a.add_rsp(0x28)
    a.ret()
    fn_end = a.rva

    text_bytes = a.finalize()
    unw = bytearray([0x19, 4, 1, 0, 4, 0x42, 0, 0])  # v1, EHANDLER|UHANDLER, alloc 0x28
    unw.extend(struct.pack("<II", thunk_rva, 350))
    for i in range(350):
        if i == 320:
            unw.extend(struct.pack("<IIII", try_start, try_end, fin_rva, 0))
        elif i == 321:
            unw.extend(struct.pack("<IIII", try_start, try_end, 1, exc_rva))
        else:
            unw.extend(struct.pack("<IIII", 0x1F00, 0x1F04, 1, exc_rva))
    rdata[0x200 : 0x200 + len(unw)] = unw
    pdata = bytearray(0x1000)
    struct.pack_into("<III", pdata, 0, entry_rva, fn_end, 0x2200)

    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 4, 0, 0, 0, 0xF0, 0x0022)
    opt = 0x98
    struct.pack_into("<HBBIIIII", hdr, opt, 0x020B, 14, 0, 0x1000, rdata_size + 0x2000, 0, entry_rva, 0x1000)
    struct.pack_into("<QIIHHHHHHIIIIHHQQQQII", hdr, opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, 0x7000, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16)
    dd = opt + 112
    struct.pack_into("<II", hdr, dd + 8, 0x2000, 40)
    struct.pack_into("<II", hdr, dd + 24, 0x6000, 12)
    struct.pack_into("<II", hdr, dd + 96, 0x2080, 16)
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x0400, 0x60000020),
        (b".rdata\x00\x00", rdata_size, 0x2000, rdata_size, 0x1400, 0x40000040),
        (b".data\x00\x00\x00", 0x1000, data_rva, 0x1000, 0x1400 + rdata_size, 0xC0000040),
        (b".pdata\x00\x00", 0x1000, 0x6000, 0x1000, 0x2400 + rdata_size, 0x40000040),
    ]
    for idx, (name, vs, rva, rs, rp, ch) in enumerate(secs):
        off = opt + 0xF0 + idx * 40
        hdr[off : off + 8] = name
        struct.pack_into("<IIIIIIHHI", hdr, off + 8, vs, rva, rs, rp, 0, 0, 0, 0, ch)
    return bytes(hdr) + text_bytes.ljust(0x1000, b"\xCC") + bytes(rdata) + bytes(0x1000) + bytes(pdata)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarLargeSehSiloEcpAndWdm(KevlarTestBase):
    def _run_sys(self, raw: bytes, name: str) -> None:
        with tempfile.TemporaryDirectory() as td:
            cp, summary = self.run_kevlar(Path(td), raw, driver_name=name)
            self.assertEqual(
                int(summary["driver_entry_status"], 16),
                0,
                json.dumps(summary, indent=2) + "\n" + cp.stdout[-2500:],
            )

    def test_01_large_scope_table_except_and_finally(self) -> None:
        self._run_sys(_build_large_seh_sys(), "large_seh.sys")

    def test_02_silo_monitor_contexts_and_attach(self) -> None:
        imports = [
            "PsRegisterSiloMonitor", "PsStartSiloMonitor", "PsUnregisterSiloMonitor",
            "PsGetSiloMonitorContextSlot", "PsAllocSiloContextSlot", "PsFreeSiloContextSlot",
            "PsCreateSiloContext", "PsInsertSiloContext", "PsGetSiloContext",
            "PsGetPermanentSiloContext", "PsReferenceSiloContext", "PsDereferenceSiloContext",
            "PsGetHostSilo", "PsGetCurrentSilo", "PsGetCurrentServerSilo",
            "PsGetParentSilo", "PsGetJobSilo", "PsIsHostSilo",
            "PsIsCurrentThreadInServerSilo", "PsGetSiloIdentifier", "IoGetSilo",
            "PsAttachSiloToCurrentThread", "PsDetachSiloFromCurrentThread",
        ]
        reg, mon, slot, ctx, out = DATA_RVA, DATA_RVA + 0x40, DATA_RVA + 0x50, DATA_RVA + 0x60, DATA_RVA + 0x70
        job_silo, cb_create, cb_term, cb_clean = DATA_RVA + 0x80, DATA_RVA + 0x90, DATA_RVA + 0x98, DATA_RVA + 0xA0

        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("create_cb")
            a.emit(b"\x48\x85\xC9")
            a.jz("create_ok")
            a.mov_reg_imm64(RAX, 0xC0000001)
            a.ret()
            a.label("create_ok")
            _store_rva64_imm(a, cb_create, 1)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("term_cb")
            _store_rva64_imm(a, cb_term, 1)
            a.ret()

            a.label("clean_cb")
            _store_rva64_reg(a, cb_clean, RCX)
            a.ret()

            entry = a.label("entry")
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x48)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsIsHostSilo"])
            a.fail_if_zero(1, "epilog")
            for idx, fn in enumerate([
                "PsGetHostSilo", "PsGetCurrentServerSilo", "PsGetCurrentSilo",
                "PsGetParentSilo", "PsIsCurrentThreadInServerSilo", "PsGetSiloIdentifier", "IoGetSilo",
            ], 2):
                a.xor_reg_reg(RCX)
                a.call_iat(iat[fn])
                a.fail_if_nonzero_eax(idx, "epilog")
            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, job_silo)
            a.call_iat(iat["PsGetJobSilo"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_reg_imm64(RCX, 0x1234)
            a.call_iat(iat["PsAttachSiloToCurrentThread"])
            a.mov_reg_reg(R12, RAX)
            a.call_iat(iat["PsGetCurrentSilo"])
            _expect_eax(a, 0x1234, 10, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PsDetachSiloFromCurrentThread"])
            a.call_iat(iat["PsGetCurrentSilo"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.lea_reg_rva(RAX, reg)
            a.emit(b"\xC6\x00\x01\xC6\x40\x01\x01")  # Version=1, MonitorHost=1
            _store_rva64_lbl(a, reg + 0x10, "create_cb")
            _store_rva64_lbl(a, reg + 0x18, "term_cb")
            a.lea_reg_rva(RCX, reg)
            a.lea_reg_rva(RDX, mon)
            a.call_iat(iat["PsRegisterSiloMonitor"])
            a.fail_if_nonzero_eax(12, "epilog")

            _load_reg_from_rva(a, RCX, mon)
            a.call_iat(iat["PsStartSiloMonitor"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_rax_rva64(cb_create)
            _expect_eax(a, 1, 14, "epilog")

            _load_reg_from_rva(a, RCX, mon)
            a.call_iat(iat["PsGetSiloMonitorContextSlot"])
            a.fail_if_zero(15, "epilog")

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, slot)
            a.call_iat(iat["PsAllocSiloContextSlot"])
            a.fail_if_nonzero_eax(16, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x40)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "clean_cb")
            _rsp_ptr(a, 0x20, ctx)
            a.call_iat(iat["PsCreateSiloContext"])
            a.fail_if_nonzero_eax(17, "epilog")
            _load_reg_from_rva(a, R13, ctx)

            a.xor_reg_reg(RCX)
            _load_edx_dword(a, slot)
            a.mov_reg_reg(R8, R13)
            a.call_iat(iat["PsInsertSiloContext"])
            a.fail_if_nonzero_eax(18, "epilog")

            a.xor_reg_reg(RCX)
            _load_edx_dword(a, slot)
            a.lea_reg_rva(R8, out)
            a.call_iat(iat["PsGetSiloContext"])
            a.fail_if_nonzero_eax(19, "epilog")
            a.mov_rax_rva64(out)
            _expect_rax_eq(a, R13, 20, "epilog")

            a.xor_reg_reg(RCX)
            _load_edx_dword(a, slot)
            a.lea_reg_rva(R8, out)
            a.call_iat(iat["PsGetPermanentSiloContext"])
            a.fail_if_nonzero_eax(21, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["PsReferenceSiloContext"])
            for _ in range(3):  # create(1)+insert(1)+get(1)+ref(1)=4 -> 1 remaining
                a.mov_reg_reg(RCX, R13)
                a.call_iat(iat["PsDereferenceSiloContext"])

            a.lea_reg_rva(R10, slot)
            a.emit(b"\x41\x8B\x0A")
            a.call_iat(iat["PsFreeSiloContextSlot"])
            a.fail_if_nonzero_eax(22, "epilog")
            a.mov_rax_rva64(cb_clean)
            _expect_rax_eq(a, R13, 23, "epilog")

            _load_reg_from_rva(a, RCX, mon)
            a.call_iat(iat["PsUnregisterSiloMonitor"])
            _load_reg_from_rva(a, RCX, mon)
            a.call_iat(iat["PsUnregisterSiloMonitor"])
            a.mov_rax_rva64(cb_term)
            _expect_eax(a, 1, 24, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()
            return entry

        self._run_sys(build_multi_dll_sys([("ntoskrnl.exe", imports)], code), "silo_test.sys")

    def test_03_unicode_prefix_table_longest_match(self) -> None:
        imports = [
            "RtlInitializeUnicodePrefix", "RtlInsertUnicodePrefix",
            "RtlFindUnicodePrefix", "RtlRemoveUnicodePrefix", "RtlNextUnicodePrefix",
        ]
        data = bytearray(DATA_SIZE)
        tbl, e1, e2, e3 = DATA_RVA, DATA_RVA + 0x40, DATA_RVA + 0x80, DATA_RVA + 0xC0
        strs = [
            (DATA_RVA + 0x100, 0x200, r"\Device"),
            (DATA_RVA + 0x110, 0x240, r"\Device\Harddisk"),
            (DATA_RVA + 0x120, 0x2A0, r"\Device\Harddisk\Volume1"),
            (DATA_RVA + 0x130, 0x320, r"\device\harddisk\volume1\foo.txt"),
            (DATA_RVA + 0x140, 0x3A0, r"\Device\Harddisk2\bar"),
            (DATA_RVA + 0x150, 0x420, r"\Other\Path"),
        ]
        lens = [_put_wstr(data, off, txt) for _, off, txt in strs]

        def code(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x30)
            for (u_rva, off, _), ln in zip(strs, lens):
                _init_us(a, u_rva, DATA_RVA + off, ln)
            a.lea_reg_rva(RCX, tbl)
            a.call_iat(iat["RtlInitializeUnicodePrefix"])

            for idx, (u_rva, e_rva) in enumerate(zip([s[0] for s in strs[:3]], [e1, e2, e3]), 1):
                a.lea_reg_rva(RCX, tbl)
                a.lea_reg_rva(RDX, u_rva)
                a.lea_reg_rva(R8, e_rva)
                a.call_iat(iat["RtlInsertUnicodePrefix"])
                a.fail_if_zero(idx, "epilog")

            a.lea_reg_rva(RCX, tbl)
            a.lea_reg_rva(RDX, strs[3][0])
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlFindUnicodePrefix"])
            a.lea_reg_rva(R12, e3)
            _expect_rax_eq(a, R12, 0x10, "epilog")

            a.lea_reg_rva(RCX, tbl)
            a.lea_reg_rva(RDX, strs[4][0])
            a.xor_reg_reg(R8)
            a.call_iat(iat["RtlFindUnicodePrefix"])
            a.lea_reg_rva(R12, e1)
            _expect_rax_eq(a, R12, 0x11, "epilog")

            a.lea_reg_rva(RCX, tbl)
            a.lea_reg_rva(RDX, strs[5][0])
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlFindUnicodePrefix"])
            a.fail_if_nonzero_eax(0x12, "epilog")

            for step, restart in [(0x13, 1), (0x14, 0), (0x15, 0)]:
                a.lea_reg_rva(RCX, tbl)
                a.mov_reg_imm64(RDX, restart)
                a.call_iat(iat["RtlNextUnicodePrefix"])
                a.fail_if_zero(step, "epilog")
            a.lea_reg_rva(RCX, tbl)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["RtlNextUnicodePrefix"])
            a.fail_if_nonzero_eax(0x16, "epilog")

            a.lea_reg_rva(RCX, tbl)
            a.lea_reg_rva(RDX, e3)
            a.call_iat(iat["RtlRemoveUnicodePrefix"])
            a.lea_reg_rva(RCX, tbl)
            a.lea_reg_rva(RDX, strs[3][0])
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlFindUnicodePrefix"])
            a.lea_reg_rva(R12, e2)
            _expect_rax_eq(a, R12, 0x17, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            a.pop_reg(R12)
            a.ret()
            return entry

        self._run_sys(build_multi_dll_sys([("ntoskrnl.exe", imports)], code, bytes(data)), "prefix_test.sys")

    def test_04_flt_sd_instance_info_and_ecp_lifecycle(self) -> None:
        flt_imports = [
            "FltRegisterFilter", "FltStartFiltering", "FltUnregisterFilter",
            "FltBuildDefaultSecurityDescriptor", "FltFreeSecurityDescriptor", "FltGetInstanceInformation",
            "FltInitExtraCreateParameterLookasideList", "FltDeleteExtraCreateParameterLookasideList",
            "FltAllocateExtraCreateParameterFromLookasideList", "FltAllocateExtraCreateParameter",
            "FltFreeExtraCreateParameter", "FltAllocateExtraCreateParameterList",
            "FltFreeExtraCreateParameterList", "FltInsertExtraCreateParameter",
            "FltFindExtraCreateParameter", "FltRemoveExtraCreateParameter",
            "FltAcknowledgeEcp", "FltIsEcpAcknowledged", "FltIsEcpFromUserMode",
            "FltPrepareToReuseEcp", "FltGetEcpListFromCallbackData", "FltSetEcpListIntoCallbackData",
        ]
        nt_imports = ["SeAccessCheck", "FsRtlSetEcpListIntoIrp", "FsRtlGetEcpListFromIrp"]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IHH8s", data, 0x000, 0x11111111, 0x2222, 0x3333, b"\x01\x02\x03\x04\x05\x06\x07\x08")
        struct.pack_into("<IHH8s", data, 0x010, 0xAAAAAAAA, 0xBBBB, 0xCCCC, b"\x11\x12\x13\x14\x15\x16\x17\x18")
        struct.pack_into("<HH", data, 0x040, 0x0068, 0x0203)
        g1, g2, reg = DATA_RVA, DATA_RVA + 0x10, DATA_RVA + 0x40
        flt, inst, sd, subj = DATA_RVA + 0xB0, DATA_RVA + 0xB8, DATA_RVA + 0xC0, DATA_RVA + 0xD0
        granted, acc_st, bret, ibuf = DATA_RVA + 0x100, DATA_RVA + 0x104, DATA_RVA + 0x108, DATA_RVA + 0x120
        look, elist, ecp1, ecp2 = DATA_RVA + 0x300, DATA_RVA + 0x380, DATA_RVA + 0x388, DATA_RVA + 0x390
        out_ecp, out_sz, clean_cnt, irp, cbd = DATA_RVA + 0x398, DATA_RVA + 0x3A0, DATA_RVA + 0x3B0, DATA_RVA + 0x400, DATA_RVA + 0x480

        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("setup_cb")
            a.emit(b"\x48\x8B\x41\x18")
            a.mov_rva64_rax(inst)
            a.xor_reg_reg(RAX)
            a.ret()

            a.label("ecp_clean_cb")
            a.mov_rax_rva64(clean_cnt)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(clean_cnt)
            a.ret()

            entry = a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x60)
            a.mov_reg_reg(R12, RCX)

            a.lea_reg_rva(RCX, sd)
            a.mov_reg_imm64(RDX, 0x001F01FF)
            a.call_iat(iat["FltBuildDefaultSecurityDescriptor"])
            a.fail_if_nonzero_eax(1, "epilog")
            _load_reg_from_rva(a, RCX, sd)
            a.lea_reg_rva(RDX, subj)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x001F01FF)
            for off in (0x20, 0x28, 0x30, 0x38):
                _rsp_imm(a, off, 0)
            _rsp_ptr(a, 0x40, granted)
            _rsp_ptr(a, 0x48, acc_st)
            a.call_iat(iat["SeAccessCheck"])
            a.fail_if_zero(2, "epilog")
            a.lea_reg_rva(R10, acc_st)
            a.emit(b"\x41\x8B\x02")
            a.fail_if_nonzero_eax(3, "epilog")
            _load_reg_from_rva(a, RCX, sd)
            a.call_iat(iat["FltFreeSecurityDescriptor"])

            _store_rva64_lbl(a, reg + 0x20, "setup_cb")
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, reg)
            a.lea_reg_rva(R8, flt)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(4, "epilog")
            _load_reg_from_rva(a, RCX, flt)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(inst)
            a.fail_if_zero(6, "epilog")

            for cls in range(4):
                _load_reg_from_rva(a, RCX, inst)
                a.mov_reg_imm64(RDX, cls)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                _rsp_ptr(a, 0x20, bret)
                a.call_iat(iat["FltGetInstanceInformation"])
                _expect_eax(a, 0xC0000023, 10 + cls * 2, "epilog")
                _load_reg_from_rva(a, RCX, inst)
                a.mov_reg_imm64(RDX, cls)
                a.lea_reg_rva(R8, ibuf)
                a.mov_reg_imm64(R9, 0x1C0)
                _rsp_ptr(a, 0x20, bret)
                a.call_iat(iat["FltGetInstanceInformation"])
                a.fail_if_nonzero_eax(11 + cls * 2, "epilog")
                if cls == 3:
                    a.lea_reg_rva(R10, ibuf)
                    a.emit(b"\x41\x8B\x42\x04")
                    _expect_eax(a, 1, 20, "epilog")
                    a.emit(b"\x41\x8B\x42\x10")
                    _expect_eax(a, 2, 21, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, look)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x40)
            _rsp_imm(a, 0x20, 0x54454350)
            a.call_iat(iat["FltInitExtraCreateParameterLookasideList"])
            a.fail_if_nonzero_eax(30, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, g1)
            a.mov_reg_imm64(R8, 0x20)
            a.xor_reg_reg(R9)
            _rsp_imm(a, 0x20, 0)
            _rsp_ptr(a, 0x28, look)
            _rsp_ptr(a, 0x30, ecp1)
            a.call_iat(iat["FltAllocateExtraCreateParameterFromLookasideList"])
            a.fail_if_nonzero_eax(31, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, g1)
            a.mov_reg_imm64(R8, 0x20)
            a.xor_reg_reg(R9)
            a.lea_reg_label(RAX, "ecp_clean_cb")
            a.mov_rsp_off_reg(0x20, RAX)
            _rsp_imm(a, 0x28, 0x54454350)
            _rsp_ptr(a, 0x30, ecp2)
            a.call_iat(iat["FltAllocateExtraCreateParameter"])
            a.fail_if_nonzero_eax(32, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, elist)
            a.call_iat(iat["FltAllocateExtraCreateParameterList"])
            a.fail_if_nonzero_eax(33, "epilog")

            for ecp_rva, expect, code_id in [(ecp1, 0, 34), (ecp2, 0xC0000035, 35)]:
                _load_reg_from_rva(a, RCX, flt)
                _load_reg_from_rva(a, RDX, elist)
                _load_reg_from_rva(a, R8, ecp_rva)
                a.call_iat(iat["FltInsertExtraCreateParameter"])
                _expect_eax(a, expect, code_id, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, elist)
            a.lea_reg_rva(R8, g2)
            a.lea_reg_rva(R9, out_ecp)
            _rsp_ptr(a, 0x20, out_sz)
            a.call_iat(iat["FltFindExtraCreateParameter"])
            _expect_eax(a, 0xC0000225, 36, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltAcknowledgeEcp"])
            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltIsEcpAcknowledged"])
            a.fail_if_zero(37, "epilog")
            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltIsEcpFromUserMode"])
            a.fail_if_nonzero_eax(38, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, elist)
            a.lea_reg_rva(R8, g1)
            a.lea_reg_rva(R9, out_ecp)
            _rsp_ptr(a, 0x20, out_sz)
            a.call_iat(iat["FltRemoveExtraCreateParameter"])
            a.fail_if_nonzero_eax(39, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltPrepareToReuseEcp"])
            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltIsEcpAcknowledged"])
            a.fail_if_nonzero_eax(40, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, elist)
            _load_reg_from_rva(a, R8, ecp2)
            a.call_iat(iat["FltInsertExtraCreateParameter"])
            a.fail_if_nonzero_eax(41, "epilog")

            a.lea_reg_rva(RCX, irp)
            _load_reg_from_rva(a, RDX, elist)
            a.call_iat(iat["FsRtlSetEcpListIntoIrp"])
            a.fail_if_nonzero_eax(42, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, irp)
            a.lea_reg_rva(R8, out_ecp)
            a.call_iat(iat["FltGetEcpListFromCallbackData"])
            a.fail_if_nonzero_eax(43, "epilog")
            a.mov_rax_rva64(out_ecp)
            _load_reg_from_rva(a, R10, elist)
            _expect_rax_eq(a, R10, 45, "epilog")

            a.lea_reg_rva(RCX, irp)
            a.lea_reg_rva(RDX, out_ecp)
            a.call_iat(iat["FsRtlGetEcpListFromIrp"])
            a.fail_if_nonzero_eax(46, "epilog")
            a.mov_rax_rva64(out_ecp)
            _load_reg_from_rva(a, R10, elist)
            _expect_rax_eq(a, R10, 47, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, cbd)
            _load_reg_from_rva(a, R8, elist)
            a.call_iat(iat["FltSetEcpListIntoCallbackData"])
            a.fail_if_nonzero_eax(48, "epilog")
            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, cbd)
            a.lea_reg_rva(R8, out_ecp)
            a.call_iat(iat["FltGetEcpListFromCallbackData"])
            a.fail_if_nonzero_eax(49, "epilog")
            a.mov_rax_rva64(out_ecp)
            _load_reg_from_rva(a, R10, elist)
            _expect_rax_eq(a, R10, 50, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, ecp1)
            a.call_iat(iat["FltFreeExtraCreateParameter"])
            _load_reg_from_rva(a, RCX, flt)
            _load_reg_from_rva(a, RDX, elist)
            a.call_iat(iat["FltFreeExtraCreateParameterList"])
            a.mov_rax_rva64(clean_cnt)
            _expect_eax(a, 1, 44, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, cbd)
            a.lea_reg_rva(R8, out_ecp)
            a.call_iat(iat["FltGetEcpListFromCallbackData"])
            a.fail_if_nonzero_eax(51, "epilog")
            a.mov_rax_rva64(out_ecp)
            a.fail_if_nonzero_eax(52, "epilog")

            _load_reg_from_rva(a, RCX, flt)
            a.lea_reg_rva(RDX, look)
            a.xor_reg_reg(R8)
            a.call_iat(iat["FltDeleteExtraCreateParameterLookasideList"])
            _load_reg_from_rva(a, RCX, flt)
            a.call_iat(iat["FltUnregisterFilter"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R12)
            a.ret()
            return entry

        raw = build_multi_dll_sys([("fltmgr.sys", flt_imports), ("ntoskrnl.exe", nt_imports)], code, bytes(data))
        self._run_sys(raw, "flt_ecp_info.sys")

    def test_05_wdm_startio_drvreg_whea_hid_and_wmi_query(self) -> None:
        nt_imports = [
            "IoSetStartIoAttributes", "IoOpenDriverRegistryKey", "ZwClose",
            "WheaConfigureErrorSource", "WheaReportHwError", "WmiQueryTraceInformation",
        ]
        hid_imports = ["HidRegisterMinidriver", "HidNotifyPresence"]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<I", data, 0x000, 1)
        struct.pack_into("<IIII", data, 0x020, 0x50525445, 1, 0x40, 0)
        struct.pack_into("<IIQQIBBB", data, 0x080, 1, 0, 0, 0, 0x20, 0, 0, 0)
        cfg, pkt, hid_reg = DATA_RVA, DATA_RVA + 0x20, DATA_RVA + 0x80
        key, req, wbuf, dev = DATA_RVA + 0xC0, DATA_RVA + 0xD0, DATA_RVA + 0xE0, DATA_RVA + 0x100

        def code(a: Asm64, iat: dict[str, int]) -> int:
            entry = a.label("entry")
            a.push_reg(R12)
            a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RCX)

            a.lea_reg_rva(RCX, dev)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["IoSetStartIoAttributes"])

            for flags, expect, step in [(1, 0xC000000D, 1), (0, 0, 2)]:
                a.mov_reg_reg(RCX, R12)
                a.xor_reg_reg(RDX)
                a.mov_reg_imm64(R8, 0x000F003F)
                a.mov_reg_imm64(R9, flags)
                _rsp_ptr(a, 0x20, key)
                a.call_iat(iat["IoOpenDriverRegistryKey"])
                _expect_eax(a, expect, step, "epilog")
            a.mov_rax_rva64(key)
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_reg_imm64(RCX, 1)
            a.lea_reg_rva(RDX, cfg)
            a.call_iat(iat["WheaConfigureErrorSource"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_rva(RCX, pkt)
            a.call_iat(iat["WheaReportHwError"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.lea_reg_rva(RAX, hid_reg)
            a.emit(b"\x4C\x89\x60\x08")
            a.lea_reg_rva(RCX, hid_reg)
            a.call_iat(iat["hidclass.sys!HidRegisterMinidriver"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.lea_reg_rva(RCX, dev)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["hidclass.sys!HidNotifyPresence"])
            a.fail_if_nonzero_eax(7, "epilog")

            for cls, buf_rva, blen, expect, step in [
                (0, 0, 0, 0xC0000023, 8), (0, wbuf, 8, 0, 9),
                (2, wbuf, 4, 0, 10), (99, wbuf, 8, 0xC0000003, 11),
            ]:
                a.mov_reg_imm64(RCX, cls)
                if buf_rva:
                    a.lea_reg_rva(RDX, buf_rva)
                else:
                    a.xor_reg_reg(RDX)
                a.mov_reg_imm64(R8, blen)
                a.lea_reg_rva(R9, req)
                _rsp_imm(a, 0x20, 0)
                a.call_iat(iat["WmiQueryTraceInformation"])
                _expect_eax(a, expect, step, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x38)
            a.pop_reg(R12)
            a.ret()
            return entry

        raw = build_multi_dll_sys([("ntoskrnl.exe", nt_imports), ("hidclass.sys", hid_imports)], code, bytes(data))
        self._run_sys(raw, "wdm_whea_hid_wmi.sys")


if __name__ == "__main__":
    unittest.main()
