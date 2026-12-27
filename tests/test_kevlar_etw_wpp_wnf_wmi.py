#!/usr/bin/env python3
"""Integration tests for ETW, WPP Recorder, wmilib, WMI, WNF, and Rtl*Feature* APIs."""
from __future__ import annotations

import json, struct, sys, tempfile, unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15, Asm64, KevlarTestBase  # type: ignore[no-redef]

TEXT_RVA, TEXT_SIZE = 0x1000, 0x2000
RDATA_RVA, RDATA_SIZE = 0x3000, 0x2000
DATA_RVA, DATA_SIZE = 0x5000, 0x2000
IMG_SIZE = 0x7000


def build_multi_dll_sys(dll_imports: list[tuple[str, list[str]]], code_builder, data_blob: bytes = b"") -> bytes:
    """Build a PE32+ x64 .sys importing from one or more kernel modules."""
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
            iat_rvas[f"{dll_name}!{fn}"] = RDATA_RVA + iat_base + cur_slot * 8
            iat_rvas.setdefault(fn, RDATA_RVA + iat_base + cur_slot * 8)
            str_off += (2 + len(fn_bytes) + 1) & ~1
            cur_slot += 1
        cur_slot += 1
        struct.pack_into("<IIIII", rdata, d_idx * 20, RDATA_RVA + this_ilt_off, 0, 0, dll_rva, RDATA_RVA + this_iat_off)

    assert str_off <= RDATA_SIZE, f".rdata overflow: {str_off:#x}"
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


def _expect_status(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_st_ok_{fail_code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected); a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code); a.jmp_label(epilog)
    a.label(ok)


def _wnf_info(a: Asm64, slot: int, cls: int, sz: int) -> None:
    a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.mov_reg_imm64(RDX, cls); a.xor_reg_reg(R8)
    a.lea_reg_rva(R9, DATA_RVA + 0x308); a.mov_reg_imm64(RAX, sz); a.mov_rsp_off_reg(0x20, RAX)
    a.call_iat(slot)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarEtwWppWnfWmi(KevlarTestBase):
    def _assert_clean_pass(self, cp, summary: dict) -> None:
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2) + "\n" + cp.stdout[-2000:])
        self.assertNotIn("not found", cp.stdout.lower().split("starting emulation")[-1])

    def test_etw_lifecycle_and_tracelogging(self) -> None:
        imports = [("ntoskrnl.exe", [
            "EtwRegister", "EtwUnregister", "EtwWrite", "EtwWriteTransfer", "EtwWriteEx", "EtwWriteString",
            "EtwEventEnabled", "EtwProviderEnabled", "EtwSetInformation", "EtwActivityIdControl",
            "EtwRegisterClassicProvider", "EtwUnregisterClassicProvider",
        ])]
        data = bytearray(DATA_SIZE)
        data[0x000:0x010] = struct.pack("<IHH8B", 0x11223344, 0x5566, 0x7788, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01)
        prov_name = b"SynthTLProv\x00"
        traits = struct.pack("<H", 2 + len(prov_name)) + prov_name
        data[0x020 : 0x020 + len(traits)] = traits
        data[0x040:0x050] = struct.pack("<HBBBBHQ", 7, 1, 0, 4, 0, 0, 0x10)
        data[0x060:0x068] = b"ETWPAYLD"
        data[0x078:0x080] = struct.pack("<II", 8, 0)
        w = "KevlarEtwMessage".encode("utf-16le") + b"\x00\x00"
        data[0x100 : 0x100 + len(w)] = w
        over = ("A" * 1025).encode("utf-16le") + b"\x00\x00"
        data[0x200 : 0x200 + len(over)] = over
        data[0xC00:0xC10] = struct.pack("<IHH8B", 0xCAFEBABE, 0x1234, 0x5678, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x58)
            a.lea_reg_rva(RCX, DATA_RVA); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0xD00)
            a.call_iat(iat["EtwRegister"]); a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xD00); a.fail_if_zero(2, "epilog"); a.mov_reg_reg(R12, RAX)

            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.call_iat(iat["EtwEventEnabled"])
            a.test_al_al(); a.jz("ev_off"); a.mov_reg_imm64(RAX, 0xC0000F03); a.jmp_label("epilog"); a.label("ev_off")
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 4); a.mov_reg_imm64(R8, 0x10); a.call_iat(iat["EtwProviderEnabled"])
            a.test_al_al(); a.jz("pr_off"); a.mov_reg_imm64(RAX, 0xC0000F04); a.jmp_label("epilog"); a.label("pr_off")

            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 2); a.lea_reg_rva(R8, DATA_RVA + 0x020); a.mov_reg_imm64(R9, len(traits))
            a.call_iat(iat["EtwSetInformation"]); a.fail_if_nonzero_eax(5, "epilog")
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 2); a.lea_reg_rva(R8, DATA_RVA + 0x020); a.mov_reg_imm64(R9, 0x10001)
            a.call_iat(iat["EtwSetInformation"]); _expect_status(a, 0xC000000D, 0xC0000F06, "epilog")

            a.lea_reg_rva(RAX, DATA_RVA + 0x060); a.mov_rva64_rax(DATA_RVA + 0x070)
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, DATA_RVA + 0x070); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["EtwWrite"]); a.fail_if_nonzero_eax(7, "epilog")

            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.lea_reg_rva(R8, DATA_RVA + 0xC00); a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 1); a.mov_rsp_off_reg(0x20, RAX); a.lea_reg_rva(RAX, DATA_RVA + 0x070); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["EtwWriteTransfer"]); a.fail_if_nonzero_eax(8, "epilog")

            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x20, RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 129); a.mov_rsp_off_reg(0x30, RAX); a.lea_reg_rva(RAX, DATA_RVA + 0x070); a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["EtwWriteEx"]); _expect_status(a, 0xC000000D, 0xC0000F09, "epilog")

            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 4); a.mov_reg_imm64(R8, 1); a.lea_reg_rva(R9, DATA_RVA + 0x100)
            a.call_iat(iat["EtwWriteString"]); a.fail_if_nonzero_eax(10, "epilog")
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 4); a.mov_reg_imm64(R8, 1); a.lea_reg_rva(R9, DATA_RVA + 0x200)
            a.call_iat(iat["EtwWriteString"]); _expect_status(a, 0xC000000D, 0xC0000F0B, "epilog")

            a.mov_reg_imm64(RCX, 3); a.lea_reg_rva(RDX, DATA_RVA + 0xD10); a.call_iat(iat["EtwActivityIdControl"]); a.fail_if_nonzero_eax(12, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xD10); a.fail_if_zero(13, "epilog")
            a.mov_reg_imm64(RCX, 2); a.lea_reg_rva(RDX, DATA_RVA + 0xC00); a.call_iat(iat["EtwActivityIdControl"]); a.fail_if_nonzero_eax(14, "epilog")
            a.mov_reg_imm64(RCX, 1); a.lea_reg_rva(RDX, DATA_RVA + 0xD20); a.call_iat(iat["EtwActivityIdControl"]); a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xD20); a.mov_reg_reg(R13, RAX); a.mov_rax_rva64(DATA_RVA + 0xC00)
            a.cmp_rax_reg(R13); a.jz("act_ok"); a.mov_reg_imm64(RAX, 0xC0000F10); a.jmp_label("epilog"); a.label("act_ok")
            a.mov_reg_imm64(RCX, 4); a.lea_reg_rva(RDX, DATA_RVA + 0xD10); a.call_iat(iat["EtwActivityIdControl"]); a.fail_if_nonzero_eax(17, "epilog")
            a.mov_reg_imm64(RCX, 5); a.lea_reg_rva(RDX, DATA_RVA + 0xD30); a.call_iat(iat["EtwActivityIdControl"]); a.fail_if_nonzero_eax(18, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, DATA_RVA + 0xD08); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["EtwRegisterClassicProvider"]); a.fail_if_nonzero_eax(19, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0xD08); a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["EtwUnregisterClassicProvider"]); a.fail_if_nonzero_eax(20, "epilog")

            a.mov_reg_reg(RCX, R12); a.call_iat(iat["EtwUnregister"]); a.fail_if_nonzero_eax(21, "epilog")
            a.mov_reg_reg(RCX, R12); a.call_iat(iat["EtwUnregister"]); _expect_status(a, 0xC0000008, 0xC0000F16, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog"); a.add_rsp(0x58); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return TEXT_RVA

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_multi_dll_sys(imports, build, bytes(data)), driver_name="etw_test.sys")
            self._assert_clean_pass(cp, summary)
            self.assertIn("SynthTLProv", cp.stdout, cp.stdout[-2000:])

    def test_wpp_recorder_and_wmilib_multi_dll(self) -> None:
        imports = [
            ("ntoskrnl.exe", [
                "ExAllocatePoolWithTag", "ExFreePoolWithTag", "IoAllocateIrp", "IoFreeIrp",
                "IoWMIRegistrationControl", "IoWMIOpenBlock", "IoWMIQuerySingleInstance",
                "IoWMISetNotificationCallback", "IoWMIHandleToInstanceName", "IoWMIWriteEvent",
                "WmiTraceMessage", "WmiTraceMessageVa",
            ]),
            ("wpprecorder.sys", [
                "WppAutoLogStart", "WppAutoLogStop", "WppAutoLogTrace", "WppAutoLogTraceVa",
                "WppAutoLogCreate", "WppAutoLogDelete", "WppAutoLogWrite", "WppAutoLogSetTag",
                "WppAutoLogGetDefaultHandle", "imp_WppRecorderReplay", "imp_WppRecorderLogCreate",
                "imp_WppRecorderLogDelete", "imp_WppRecorderLogDumpLiveData", "imp_WppRecorderLogGetDefault",
                "imp_WppRecorderLogSetIdentifier", "imp_WppRecorderConfigure",
                "imp_WppRecorderIsDefaultLogAvailable", "imp_WppRecorderGetTriageInfo",
            ]),
            ("wmilib.sys", ["WmiSystemControl", "WmiCompleteRequest", "WmiFireEvent"]),
        ]
        data = bytearray(DATA_SIZE)
        data[0x000:0x010] = struct.pack("<IHH8B", 0xAABBCCDD, 0x1122, 0x3344, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC)
        data[0x020:0x02A] = b"WPPREC_LOG"
        data[0x040:0x04E] = b"KevlarWppTest\x00"
        struct.pack_into("<II", data, 0x080, 0x20, 0x4B705774)
        data[0x090:0x09A] = b"CustomLog\x00"
        struct.pack_into("<I", data, 0x0C0, 0x30); data[0x0D8:0x0E8] = data[0x000:0x010]
        data[0x100:0x110] = b"STATIC_WMI_EVENT"

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15); a.sub_rsp(0x58)
            a.mov_reg_reg(R12, RCX)

            a.call_iat(iat["WppAutoLogGetDefaultHandle"])
            a.mov_reg_imm64(R13, 0x5750500000000001); a.cmp_rax_reg(R13); a.jz("wpp_def")
            a.mov_reg_imm64(RAX, 0xC0000E01); a.jmp_label("epilog"); a.label("wpp_def")
            a.call_iat(iat["imp_WppRecorderIsDefaultLogAvailable"]); a.test_al_al(); a.jnz("wpp_av")
            a.mov_reg_imm64(RAX, 0xC0000E02); a.jmp_label("epilog"); a.label("wpp_av")

            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.mov_reg_reg(RDX, R12); a.xor_reg_reg(R8)
            a.call_iat(iat["WppAutoLogStart"]); a.fail_if_nonzero_eax(3, "epilog")
            a.mov_reg_reg(RCX, R13); a.mov_reg_imm64(RDX, 4); a.mov_reg_imm64(R8, 1); a.lea_reg_rva(R9, DATA_RVA)
            a.mov_reg_imm64(RAX, 7); a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["WppAutoLogTrace"]); a.fail_if_nonzero_eax(4, "epilog")
            a.mov_reg_reg(RCX, R13); a.mov_reg_imm64(RDX, 4); a.mov_reg_imm64(R8, 1); a.lea_reg_rva(R9, DATA_RVA)
            a.mov_reg_imm64(RAX, 8); a.mov_rsp_off_reg(0x20, RAX); a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["WppAutoLogTraceVa"]); a.fail_if_nonzero_eax(5, "epilog")

            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x020); a.mov_reg_imm64(R8, 10)
            a.call_iat(iat["WppAutoLogWrite"]); a.fail_if_nonzero_eax(6, "epilog")
            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x020); a.mov_reg_imm64(R8, 4097)
            a.call_iat(iat["WppAutoLogWrite"]); _expect_status(a, 0xC000000D, 0xC0000E07, "epilog")

            a.mov_reg_reg(RCX, R13); a.lea_reg_rva(RDX, DATA_RVA + 0x310); a.lea_reg_rva(R8, DATA_RVA + 0x318); a.xor_reg_reg(R9)
            a.call_iat(iat["imp_WppRecorderLogDumpLiveData"]); a.fail_if_nonzero_eax(8, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x310); a.fail_if_zero(9, "epilog")
            a.mov_reg_reg(RCX, RAX); a.xor_reg_reg(RDX); a.call_iat(iat["ExFreePoolWithTag"])

            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x080); a.lea_reg_rva(R8, DATA_RVA + 0x320)
            a.call_iat(iat["imp_WppRecorderLogCreate"]); a.fail_if_nonzero_eax(10, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x320); a.mov_reg_reg(R14, RAX)
            a.mov_reg_reg(RCX, R14); a.lea_reg_rva(RDX, DATA_RVA + 0x040); a.call_iat(iat["imp_WppRecorderLogSetIdentifier"]); a.fail_if_nonzero_eax(11, "epilog")
            a.mov_reg_reg(RCX, R14); a.mov_reg_imm64(RDX, 0x41424344); a.call_iat(iat["WppAutoLogSetTag"]); a.fail_if_nonzero_eax(12, "epilog")
            a.mov_reg_reg(RCX, R12); a.mov_reg_reg(RDX, R14); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 9)
            a.call_iat(iat["imp_WppRecorderReplay"]); a.fail_if_nonzero_eax(13, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x340); a.call_iat(iat["imp_WppRecorderGetTriageInfo"]); a.fail_if_nonzero_eax(14, "epilog")
            a.xor_reg_reg(RCX); a.call_iat(iat["imp_WppRecorderConfigure"]); a.fail_if_nonzero_eax(15, "epilog")
            a.call_iat(iat["imp_WppRecorderLogGetDefault"]); a.cmp_rax_reg(R13); a.jz("rec_def")
            a.mov_reg_imm64(RAX, 0xC0000E10); a.jmp_label("epilog"); a.label("rec_def")
            a.mov_reg_reg(RCX, R14); a.call_iat(iat["imp_WppRecorderLogDelete"])
            a.mov_reg_reg(RCX, R12); a.lea_reg_rva(RDX, DATA_RVA + 0x328); a.call_iat(iat["WppAutoLogCreate"]); a.fail_if_nonzero_eax(17, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x328); a.mov_reg_reg(RCX, RAX); a.call_iat(iat["WppAutoLogDelete"])
            a.mov_reg_reg(RCX, R13); a.call_iat(iat["WppAutoLogStop"])

            # wmilib.sys
            a.mov_reg_imm64(RCX, 2); a.xor_reg_reg(RDX); a.call_iat(iat["IoAllocateIrp"]); a.fail_if_zero(18, "epilog"); a.mov_reg_reg(R14, RAX)
            a.emit(b"\x49\x8D\x9E\xD0\x00\x00\x00\x49\x89\x9E\xB8\x00\x00\x00\x41\xC6\x46\x42\x02")
            a.emit(b"\xC6\x03\x0E")  # Major != 0x17 -> IrpNotWmi(2)
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.mov_reg_reg(R8, R14); a.lea_reg_rva(R9, DATA_RVA + 0x330)
            a.call_iat(iat["WmiSystemControl"]); a.fail_if_nonzero_eax(19, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x330); _expect_status(a, 2, 0xC0000E14, "epilog")

            a.emit(b"\xC6\x03\x17\xC6\x43\x01\x08")  # Major=0x17, Minor=0x08 -> STATUS_SUCCESS, IrpProcessed(0)
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.mov_reg_reg(R8, R14); a.lea_reg_rva(R9, DATA_RVA + 0x330)
            a.call_iat(iat["WmiSystemControl"]); a.fail_if_nonzero_eax(21, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x330); a.fail_if_nonzero_eax(22, "epilog")

            a.emit(b"\x41\xC6\x46\x42\x02\xC6\x03\x17\xC6\x43\x01\x00")  # Minor=0x00 -> STATUS_WMI_GUID_NOT_FOUND
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.mov_reg_reg(R8, R14); a.lea_reg_rva(R9, DATA_RVA + 0x330)
            a.call_iat(iat["WmiSystemControl"]); _expect_status(a, 0xC0000295, 0xC0000E17, "epilog")

            a.xor_reg_reg(RCX); a.mov_reg_reg(RDX, R14); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 4)
            a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x20, RAX); a.call_iat(iat["WmiCompleteRequest"]); a.fail_if_nonzero_eax(24, "epilog")
            a.mov_reg_reg(RCX, R14); a.call_iat(iat["IoFreeIrp"])

            # WmiFireEvent static (untracked) + tracked pool
            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 16)
            a.lea_reg_rva(RAX, DATA_RVA + 0x100); a.mov_rsp_off_reg(0x20, RAX); a.call_iat(iat["WmiFireEvent"]); a.fail_if_nonzero_eax(25, "epilog")
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 32); a.mov_reg_imm64(R8, 0x456D6957); a.call_iat(iat["ExAllocatePoolWithTag"]); a.fail_if_zero(26, "epilog")
            a.mov_reg_reg(R15, RAX); a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA); a.xor_reg_reg(R8); a.mov_reg_imm64(R9, 32)
            a.mov_rsp_off_reg(0x20, R15); a.call_iat(iat["WmiFireEvent"]); a.fail_if_nonzero_eax(27, "epilog")

            # ntoskrnl.exe WMI
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 1); a.call_iat(iat["IoWMIRegistrationControl"]); a.fail_if_nonzero_eax(28, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, DATA_RVA + 0x360)
            a.call_iat(iat["IoWMIOpenBlock"]); a.fail_if_nonzero_eax(29, "epilog"); a.mov_rax_rva64(DATA_RVA + 0x360); a.mov_reg_reg(R15, RAX)

            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x368)
            a.mov_reg_reg(RCX, R15); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x368); a.xor_reg_reg(R9)
            a.call_iat(iat["IoWMIQuerySingleInstance"]); _expect_status(a, 0xC0000023, 0xC0000E1E, "epilog")
            a.xor_reg_reg(RCX); a.mov_rax_rva64(DATA_RVA + 0x368); a.mov_reg_reg(RDX, RAX); a.mov_reg_imm64(R8, 0x53696D57)
            a.call_iat(iat["ExAllocatePoolWithTag"]); a.fail_if_zero(31, "epilog"); a.mov_reg_reg(R14, RAX)
            a.mov_reg_reg(RCX, R15); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x368); a.mov_reg_reg(R9, R14)
            a.call_iat(iat["IoWMIQuerySingleInstance"]); a.fail_if_nonzero_eax(32, "epilog")
            a.emit(b"\x41\x8B\x46\x2C"); _expect_status(a, 0x02, 0xC0000E21, "epilog")
            a.mov_reg_reg(RCX, R14); a.xor_reg_reg(RDX); a.call_iat(iat["ExFreePoolWithTag"])

            a.mov_reg_reg(RCX, R15); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["IoWMISetNotificationCallback"]); a.fail_if_nonzero_eax(34, "epilog")
            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x370); a.mov_rva64_rax(DATA_RVA + 0x378)
            a.mov_reg_reg(RCX, R15); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x370)
            a.call_iat(iat["IoWMIHandleToInstanceName"]); a.fail_if_nonzero_eax(35, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x370); a.emit(b"\x25\xFF\xFF\x00\x00"); _expect_status(a, 28, 0xC0000E24, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x378); a.mov_reg_reg(RCX, RAX); a.xor_reg_reg(RDX); a.call_iat(iat["ExFreePoolWithTag"])

            a.mov_reg_reg(RCX, R13); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 5)
            a.call_iat(iat["WmiTraceMessage"]); a.fail_if_nonzero_eax(37, "epilog")
            a.mov_reg_reg(RCX, R13); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 6)
            a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x20, RAX); a.call_iat(iat["WmiTraceMessageVa"]); a.fail_if_nonzero_eax(38, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x0C0); a.call_iat(iat["IoWMIWriteEvent"]); a.fail_if_nonzero_eax(39, "epilog")
            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x40); a.mov_reg_imm64(R8, 0x45576D57)
            a.call_iat(iat["ExAllocatePoolWithTag"]); a.fail_if_zero(40, "epilog")
            a.mov_reg_reg(RCX, RAX); a.call_iat(iat["IoWMIWriteEvent"]); a.fail_if_nonzero_eax(41, "epilog")
            a.mov_reg_reg(RCX, R12); a.mov_reg_imm64(RDX, 2); a.call_iat(iat["IoWMIRegistrationControl"]); a.fail_if_nonzero_eax(42, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog"); a.add_rsp(0x58); a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return TEXT_RVA

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_multi_dll_sys(imports, build, bytes(data)), driver_name="wpp_wmi_test.sys")
            self._assert_clean_pass(cp, summary)

    def test_wnf_stateful_and_rtl_features(self) -> None:
        imports = [("ntoskrnl.exe", [
            "RtlQueryFeatureConfiguration", "RtlQueryFeatureConfigurationChangeStamp",
            "RtlRegisterFeatureConfigurationChangeNotification", "RtlUnregisterFeatureConfigurationChangeNotification",
            "RtlRegisterFeatureUsageProvider", "RtlNotifyFeatureUsage",
            "RtlQueryAllFeatureConfigurations", "RtlSetFeatureConfigurations",
            "RtlQueryFeatureUsageNotificationSubscriptions",
            "ExSubscribeWnfStateChange", "ExUnsubscribeWnfStateChange", "ExQueryWnfStateData", "ExUpdateWnfStateData",
            "ZwUpdateWnfStateData", "NtUpdateWnfStateData", "ZwQueryWnfStateData", "NtQueryWnfStateData",
            "ZwSubscribeWnfStateChange", "NtSubscribeWnfStateChange", "ZwUnsubscribeWnfStateChange", "NtUnsubscribeWnfStateChange",
            "ZwQueryWnfStateNameInformation", "NtQueryWnfStateNameInformation",
            "ZwCreateWnfStateName", "NtCreateWnfStateName", "ZwDeleteWnfStateName", "NtDeleteWnfStateName",
        ])]
        data = bytearray(DATA_SIZE)
        struct.pack_into("<IIIIIIII", data, 0x000, 0x123456, 4, 2, 0, 1, 0, 0x42, 0)
        struct.pack_into("<QQII", data, 0x040, 999, 1, 0x123456, 1)
        data[0x080:0x088] = b"WNFDATA!"

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x58)
            a.call_iat(iat["RtlQueryFeatureConfigurationChangeStamp"]); _expect_status(a, 1, 0xC0000D01, "epilog")
            a.mov_reg_imm64(RCX, 0x123456); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x200); a.lea_reg_rva(R9, DATA_RVA + 0x208)
            a.call_iat(iat["RtlQueryFeatureConfiguration"]); _expect_status(a, 0xC0000225, 0xC0000D02, "epilog")

            a.lea_reg_label(RCX, "feat_cb"); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x220)
            a.call_iat(iat["RtlRegisterFeatureConfigurationChangeNotification"]); a.fail_if_nonzero_eax(3, "epilog")
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 1025)
            a.call_iat(iat["RtlSetFeatureConfigurations"]); _expect_status(a, 0xC000000D, 0xC0000D04, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x040); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["RtlSetFeatureConfigurations"]); _expect_status(a, 0xC0000059, 0xC0000D05, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x048); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA); a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["RtlSetFeatureConfigurations"]); a.fail_if_nonzero_eax(6, "epilog")
            a.call_iat(iat["RtlQueryFeatureConfigurationChangeStamp"]); _expect_status(a, 2, 0xC0000D07, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x228); _expect_status(a, 1, 0xC0000D08, "epilog")

            a.mov_reg_imm64(RCX, 0x123456); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, DATA_RVA + 0x200); a.lea_reg_rva(R9, DATA_RVA + 0x208)
            a.call_iat(iat["RtlQueryFeatureConfiguration"]); a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x210); _expect_status(a, 0x42, 0xC0000D0A, "epilog")

            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x238)
            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x200); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x238)
            a.call_iat(iat["RtlQueryAllFeatureConfigurations"]); _expect_status(a, 0xC0000023, 0xC0000D0B, "epilog")
            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x200); a.lea_reg_rva(R8, DATA_RVA + 0x240); a.lea_reg_rva(R9, DATA_RVA + 0x238)
            a.call_iat(iat["RtlQueryAllFeatureConfigurations"]); a.fail_if_nonzero_eax(12, "epilog")

            a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x230); a.call_iat(iat["RtlRegisterFeatureUsageProvider"]); a.fail_if_nonzero_eax(13, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x050); a.call_iat(iat["RtlNotifyFeatureUsage"]); a.fail_if_nonzero_eax(14, "epilog")
            a.mov_reg_imm64(RAX, 77); a.mov_rva64_rax(DATA_RVA + 0x238); a.xor_reg_reg(RCX); a.lea_reg_rva(RDX, DATA_RVA + 0x238)
            a.call_iat(iat["RtlQueryFeatureUsageNotificationSubscriptions"]); a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x238); a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x220); a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["RtlUnregisterFeatureConfigurationChangeNotification"]); a.fail_if_nonzero_eax(17, "epilog")

            # WNF
            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.mov_reg_imm64(RDX, 3); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x20, RAX); a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 256); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwCreateWnfStateName"]); a.fail_if_nonzero_eax(18, "epilog")

            _wnf_info(a, iat["ZwQueryWnfStateNameInformation"], 1, 2); _expect_status(a, 0xC0000023, 0xC0000D13, "epilog")
            _wnf_info(a, iat["ZwQueryWnfStateNameInformation"], 1, 4); a.fail_if_nonzero_eax(20, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); _expect_status(a, 1, 0xC0000D15, "epilog")
            _wnf_info(a, iat["NtQueryWnfStateNameInformation"], 2, 4); a.fail_if_nonzero_eax(22, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); a.fail_if_nonzero_eax(23, "epilog")

            a.lea_reg_rva(RCX, DATA_RVA + 0x310); a.lea_reg_rva(RDX, DATA_RVA + 0x300); a.mov_reg_imm64(R8, 1); a.xor_reg_reg(R9)
            a.lea_reg_label(RAX, "wnf_cb"); a.mov_rsp_off_reg(0x20, RAX); a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ExSubscribeWnfStateChange"]); a.fail_if_nonzero_eax(24, "epilog")

            _wnf_info(a, iat["ZwQueryWnfStateNameInformation"], 2, 4); a.fail_if_nonzero_eax(25, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); _expect_status(a, 1, 0xC0000D1A, "epilog")
            _wnf_info(a, iat["ZwQueryWnfStateNameInformation"], 3, 4); a.fail_if_nonzero_eax(27, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); _expect_status(a, 1, 0xC0000D1C, "epilog")

            for fn, length, mstamp, chk, fail_c in (
                ("ExUpdateWnfStateData", 4097, 0, 0, 0xC0000D1D),
                ("ExUpdateWnfStateData", 8, 0, 0, 0),
                ("NtUpdateWnfStateData", 8, 99, 1, 0xC0000D20),
            ):
                a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.lea_reg_rva(RDX, DATA_RVA + 0x080)
                a.mov_reg_imm64(R8, length); a.xor_reg_reg(R9)
                a.xor_reg_reg(RAX); a.mov_rsp_off_reg(0x20, RAX)
                a.mov_reg_imm64(RAX, mstamp); a.mov_rsp_off_reg(0x28, RAX)
                a.mov_reg_imm64(RAX, chk); a.mov_rsp_off_reg(0x30, RAX)
                a.call_iat(iat[fn])
                if fail_c == 0:
                    a.fail_if_nonzero_eax(30, "epilog")
                    a.mov_rax_rva64(DATA_RVA + 0x318); _expect_status(a, 1, 0xC0000D1F, "epilog")
                else:
                    _expect_status(a, 0xC000000D if length > 4096 else 0xC0000001, fail_c, "epilog")

            a.xor_reg_reg(RAX); a.mov_rva64_rax(DATA_RVA + 0x320)
            a.mov_rax_rva64(DATA_RVA + 0x310); a.mov_reg_reg(RCX, RAX); a.lea_reg_rva(RDX, DATA_RVA + 0x320)
            a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x324)
            a.call_iat(iat["ExQueryWnfStateData"]); _expect_status(a, 0xC0000023, 0xC0000D21, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x310); a.mov_reg_reg(RCX, RAX); a.lea_reg_rva(RDX, DATA_RVA + 0x320)
            a.lea_reg_rva(R8, DATA_RVA + 0x330); a.lea_reg_rva(R9, DATA_RVA + 0x324)
            a.call_iat(iat["ExQueryWnfStateData"]); a.fail_if_nonzero_eax(34, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x330); a.mov_reg_imm64(R12, int.from_bytes(b"WNFDATA!", "little"))
            a.cmp_rax_reg(R12); a.jz("wnf_ok"); a.mov_reg_imm64(RAX, 0xC0000D23); a.jmp_label("epilog"); a.label("wnf_ok")

            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.lea_reg_rva(R9, DATA_RVA + 0x320)
            a.lea_reg_rva(RAX, DATA_RVA + 0x330); a.mov_rsp_off_reg(0x20, RAX); a.lea_reg_rva(RAX, DATA_RVA + 0x324); a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["NtQueryWnfStateData"]); a.fail_if_nonzero_eax(36, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.xor_reg_reg(RDX); a.mov_reg_imm64(R8, 1); a.lea_reg_rva(R9, DATA_RVA + 0x360)
            a.call_iat(iat["ZwSubscribeWnfStateChange"]); a.fail_if_nonzero_eax(37, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.call_iat(iat["NtUnsubscribeWnfStateChange"]); a.fail_if_nonzero_eax(38, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x310); a.mov_reg_reg(RCX, RAX); a.call_iat(iat["ExUnsubscribeWnfStateChange"]); a.fail_if_nonzero_eax(39, "epilog")
            a.lea_reg_rva(RCX, DATA_RVA + 0x300); a.call_iat(iat["NtDeleteWnfStateName"]); a.fail_if_nonzero_eax(40, "epilog")
            _wnf_info(a, iat["ZwQueryWnfStateNameInformation"], 1, 4); a.fail_if_nonzero_eax(41, "epilog")
            a.mov_rax_rva64(DATA_RVA + 0x308); a.fail_if_nonzero_eax(42, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog"); a.add_rsp(0x58); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            a.label("feat_cb"); a.mov_rax_rva64(DATA_RVA + 0x228); a.emit(b"\x48\xFF\xC0"); a.mov_rva64_rax(DATA_RVA + 0x228); a.ret()
            a.label("wnf_cb"); a.mov_rax_rva64(DATA_RVA + 0x318); a.emit(b"\x48\xFF\xC0"); a.mov_rva64_rax(DATA_RVA + 0x318); a.xor_reg_reg(RAX); a.ret()
            return TEXT_RVA

        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), build_multi_dll_sys(imports, build, bytes(data)), driver_name="wnf_feat_test.sys")
            self._assert_clean_pass(cp, summary)


if __name__ == "__main__":
    unittest.main()
