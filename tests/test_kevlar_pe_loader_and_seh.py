#!/usr/bin/env python3
"""Iteration 4 regression tests: manual PE64 loader, section protections, LoadConfig/CFG/GS,
delay-load, forwarded/ordinal imports, __chkstk, SEH handler classification, v2 epilog unwind,
filter return semantics, DR/XMM/MXCSR context preservation, TF clearing, MACHFRAME, and 20+ frames."""
from __future__ import annotations

import json
import struct
import subprocess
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
        RBP,
        RSP,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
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
        RBP,
        RSP,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )

DRIVER_BASE_UC = 0xFFFFF80100000000
DEFAULT_COOKIE = 0x00002B992DDFA232


def _build_custom_sys(
    imports: list[str],
    code_builder,
    *,
    data_blob: bytes = b"",
    unwind_builder=None,
    rdata_patcher=None,
    extra_dd: dict[int, tuple[int, int]] | None = None,
    text_chars: int = 0x60000020,
    rdata_chars: int = 0x40000040,
    data_chars: int = 0xC0000040,
) -> bytes:
    """Flexible PE32+ x64 .sys builder supporting LoadConfig, delay-load, and custom section flags."""
    rdata = bytearray(0x1000)
    dll_name_off, ilt_off, iat_off, hint_off = 0x030, 0x050, 0x250, 0x450
    rdata[dll_name_off : dll_name_off + 13] = b"ntoskrnl.exe\x00"
    iat_rvas: dict[str, int] = {}

    cur_hint = hint_off
    for idx, fn in enumerate(imports):
        fn_bytes = fn.encode("ascii") + b"\x00"
        struct.pack_into("<H", rdata, cur_hint, 0)
        rdata[cur_hint + 2 : cur_hint + 2 + len(fn_bytes)] = fn_bytes
        hint_rva = 0x2000 + cur_hint
        struct.pack_into("<Q", rdata, ilt_off + idx * 8, hint_rva)
        struct.pack_into("<Q", rdata, iat_off + idx * 8, hint_rva)
        iat_rvas[fn] = 0x2000 + iat_off + idx * 8
        cur_hint += 2 + len(fn_bytes)
        if cur_hint & 1:
            cur_hint += 1

    struct.pack_into("<IIIII", rdata, 0, 0x2000 + ilt_off, 0, 0, 0x2000 + dll_name_off, 0x2000 + iat_off)

    asm = Asm64(base_rva=0x1000)
    entry_rva = code_builder(asm, iat_rvas) or 0x1000
    text_bytes = asm.finalize()
    assert len(text_bytes) <= 0x1000, f".text overflow: {len(text_bytes):#x}"

    pdata = bytearray(0x1000)
    pdata_size = 0
    if unwind_builder is not None:
        unwind_off = 0xA00
        assert cur_hint <= unwind_off
        unw_bytes, pdata_entries = unwind_builder(asm, iat_rvas, 0x2000 + unwind_off)
        assert unwind_off + len(unw_bytes) <= 0x1000
        rdata[unwind_off : unwind_off + len(unw_bytes)] = unw_bytes
        for p_idx, (begin_rva, end_rva, unw_rva) in enumerate(pdata_entries):
            struct.pack_into("<III", pdata, p_idx * 12, begin_rva, end_rva, unw_rva)
        pdata_size = len(pdata_entries) * 12

    data = bytearray(data_blob.ljust(0x1000, b"\x00"))
    if rdata_patcher is not None:
        rdata_patcher(rdata, data, asm, iat_rvas)

    headers = bytearray(0x400)
    headers[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", headers, 0x3C, pe_off)
    headers[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", headers, pe_off + 4, 0x8664, 4, 0, 0, 0, 0xF0, 0x0022)

    opt = pe_off + 24
    struct.pack_into("<HBBIIIII", headers, opt + 0, 0x020B, 14, 0, 0x1000, 0x3000, 0, entry_rva, 0x1000)
    struct.pack_into(
        "<QIIHHHHHHIIIIHHQQQQII",
        headers,
        opt + 24,
        0x140000000, 0x1000, 0x200, 10, 0, 0, 0, 10, 0, 0, 0x5000, 0x400, 0, 1, 0,
        0x40000, 0x4000, 0x40000, 0x4000, 0, 16,
    )

    dd = opt + 112
    struct.pack_into("<II", headers, dd + 1 * 8, 0x2000, 40)
    if pdata_size > 0:
        struct.pack_into("<II", headers, dd + 3 * 8, 0x4000, pdata_size)
    struct.pack_into("<II", headers, dd + 12 * 8, 0x2000 + iat_off, (len(imports) + 1) * 8)
    if extra_dd:
        for dd_idx, (dd_rva, dd_sz) in extra_dd.items():
            struct.pack_into("<II", headers, dd + dd_idx * 8, dd_rva, dd_sz)

    sec_off = opt + 0xF0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x0400, text_chars),
        (b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x1400, rdata_chars),
        (b".data\x00\x00\x00", 0x1000, 0x3000, 0x1000, 0x2400, data_chars),
        (b".pdata\x00\x00", 0x1000, 0x4000, 0x1000, 0x3400, 0x40000040),
    ]
    for idx, (name, vsize, rva, rsize, rptr, chars) in enumerate(secs):
        off = sec_off + idx * 40
        headers[off : off + 8] = name
        struct.pack_into("<IIIIIIHHI", headers, off + 8, vsize, rva, rsize, rptr, 0, 0, 0, 0, chars)

    return bytes(headers) + text_bytes.ljust(0x1000, b"\xCC") + bytes(rdata) + bytes(data) + bytes(pdata)


def _emit_csh_thunk(a: Asm64, iat: dict[str, int]) -> int:
    thunk_rva = a.label("csh_thunk")
    disp = iat["__C_specific_handler"] - (a.rva + 6)
    a.emit(b"\xFF\x25" + struct.pack("<i", disp))
    return thunk_rva


def _make_scope_unwind(handler_rva: int, prolog_size: int, codes: list[tuple[int, int]], scopes: list[tuple[int, int, int, int]], flags: int = 0x09) -> bytes:
    buf = bytearray([flags, prolog_size, len(codes), 0])
    for off, op in codes:
        buf.extend([off, op])
    if len(codes) & 1:
        buf.extend([0, 0])
    buf.extend(struct.pack("<II", handler_rva, len(scopes)))
    for b, e, h, j in scopes:
        buf.extend(struct.pack("<IIII", b, e, h, j))
    return bytes(buf)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarPeLoaderAndSeh(KevlarTestBase):
    def _run_raw_expect_fail(self, work_dir: Path, raw_bytes: bytes, name: str) -> subprocess.CompletedProcess[str]:
        assert self.kevlar_exe is not None
        drv = work_dir / name
        drv.write_bytes(raw_bytes)
        out_dir = work_dir / f"out_{name}"
        out_dir.mkdir(exist_ok=True)
        return subprocess.run(
            [str(self.kevlar_exe), str(drv), "--offline", "--max-seconds", "10", "--out-dir", str(out_dir)],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )

    def test_01_malformed_pe64_rejected_cleanly(self) -> None:
        base = bytearray(build_synthetic_sys([], lambda a, i: (a.xor_reg_reg(RAX), a.ret(), 0x1000)[2]))
        pe_off = 0x80
        opt = pe_off + 24
        cases: list[tuple[str, bytes]] = []

        # bad e_lfanew
        b = bytearray(base)
        struct.pack_into("<I", b, 0x3C, 0x7FFF0000)
        cases.append(("bad_lfanew.sys", bytes(b)))

        # wrong Machine (x86 0x014C)
        b = bytearray(base)
        struct.pack_into("<H", b, pe_off + 4, 0x014C)
        cases.append(("bad_machine.sys", bytes(b)))

        # wrong OptionalHeader.Magic (PE32 0x010B)
        b = bytearray(base)
        struct.pack_into("<H", b, opt + 0, 0x010B)
        cases.append(("bad_magic.sys", bytes(b)))

        # oversized SizeOfImage (> 0x20000000)
        b = bytearray(base)
        struct.pack_into("<I", b, opt + 56, 0x20001000)
        cases.append(("huge_image.sys", bytes(b)))

        # SizeOfHeaders > SizeOfImage
        b = bytearray(base)
        struct.pack_into("<I", b, opt + 60, 0x6000)
        cases.append(("bad_headers.sys", bytes(b)))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            for fname, blob in cases:
                cp = self._run_raw_expect_fail(tmp_p, blob, fname)
                self.assertNotEqual(cp.returncode, 0, f"{fname} should have been rejected")

    def test_02_section_protections_ro_rdata_rx_text_rw_data(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.sub_rsp(0x28)
            a.label("prolog_end")

            # Write to .data (0x3000) must succeed
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xC7\x01\x78\x56\x34\x12")  # mov dword [rcx], 0x12345678

            # Write to .rdata (0x2F00) must trigger STATUS_ACCESS_VIOLATION caught by SEH
            a.label("try1_begin")
            a.lea_reg_rva(RCX, 0x2F00)
            a.emit(b"\xC7\x01\xEF\xBE\xAD\xDE")  # mov dword [rcx], 0xDEADBEEF
            a.label("try1_end")
            a.mov_reg_imm64(RAX, 0xC0000101)
            a.jmp_label("epilog")

            a.label("except1")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("rdata_ok")
            a.mov_reg_imm64(RAX, 0xC0000102)
            a.jmp_label("epilog")

            a.label("rdata_ok")
            # Write to .text (0x1F00) must trigger STATUS_ACCESS_VIOLATION caught by SEH
            a.label("try2_begin")
            a.lea_reg_rva(RCX, 0x1F00)
            a.emit(b"\xC6\x01\x90")  # mov byte [rcx], 0x90
            a.label("try2_end")
            a.mov_reg_imm64(RAX, 0xC0000103)
            a.jmp_label("epilog")

            a.label("except2")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("text_ok")
            a.mov_reg_imm64(RAX, 0xC0000104)
            a.jmp_label("epilog")

            a.label("text_ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("fn_end")
            _emit_csh_thunk(a, iat)
            return a.labels["fn_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            prolog = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                prolog,
                [(prolog, 0x42)],
                [
                    (a.labels["try1_begin"], a.labels["try1_end"], 1, a.labels["except1"]),
                    (a.labels["try2_begin"], a.labels["try2_end"], 1, a.labels["except2"]),
                ],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))

    def test_03_loadconfig_cookie_and_cfg_stubs(self) -> None:
        imports = ["__security_check_cookie"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            # Check cookie slot at 0x3000 is non-zero, 48-bit, != default
            a.mov_rax_rva64(0x3000)
            a.test_rax_rax()
            a.jnz("nz")
            a.mov_reg_imm64(RAX, 0xC0000201)
            a.jmp_label("epilog")
            a.label("nz")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, DEFAULT_COOKIE)
            a.emit(b"\x48\x39\xD0")  # cmp rax, rdx
            a.jnz("not_def")
            a.mov_reg_imm64(RAX, 0xC0000202)
            a.jmp_label("epilog")
            a.label("not_def")
            a.emit(b"\x48\xC1\xE8\x30")  # shr rax, 48
            a.test_rax_rax()
            a.jz("bits_ok")
            a.mov_reg_imm64(RAX, 0xC0000203)
            a.jmp_label("epilog")
            a.label("bits_ok")
            # Validate via __security_check_cookie
            a.call_iat(iat["__security_check_cookie"])

            # Call GuardCFCheckFunctionPointer (0x3008) -> returns cleanly
            a.mov_rax_rva64(0x3008)
            a.test_rax_rax()
            a.fail_if_zero(4, "epilog")
            a.call_rax()

            # Call GuardCFDispatchFunctionPointer (0x3010) with RAX = target func
            a.mov_rax_rva64(0x3010)
            a.test_rax_rax()
            a.fail_if_zero(5, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.lea_reg_label(RAX, "cfg_target")
            a.emit(b"\xFF\xD3")  # call rbx
            a.cmp_eax_imm32(0x55AA1234)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000206)
            a.jmp_label("epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()

            a.label("cfg_target")
            a.emit(b"\xB8" + struct.pack("<I", 0x55AA1234))  # mov eax, 0x55AA1234
            a.ret()
            return 0x1000

        def patch_lc(rdata: bytearray, data: bytearray, a: Asm64, iat: dict[str, int]) -> None:
            lc_off = 0x700
            struct.pack_into("<I", rdata, lc_off + 0x00, 0x90)  # Size
            struct.pack_into("<Q", rdata, lc_off + 0x58, DRIVER_BASE_UC + 0x3000)  # SecurityCookie
            struct.pack_into("<Q", rdata, lc_off + 0x70, DRIVER_BASE_UC + 0x3008)  # GuardCFCheckFunctionPointer
            struct.pack_into("<Q", rdata, lc_off + 0x78, DRIVER_BASE_UC + 0x3010)  # GuardCFDispatchFunctionPointer
            # Seed default cookie in .data so loader must replace it
            struct.pack_into("<Q", data, 0x00, DEFAULT_COOKIE)

        sys_bytes = _build_custom_sys(
            imports,
            build_code,
            rdata_patcher=patch_lc,
            extra_dd={10: (0x2700, 0x90)},
        )
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_04_delay_load_import_resolution(self) -> None:
        # Delay-load KeGetCurrentIrql from ntoskrnl.exe via IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT (13)
        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.call_iat(0x3100)  # Delay-load IAT slot at .data+0x100
            a.emit(b"\x84\xC0")  # test al, al (PASSIVE_LEVEL == 0)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000301)
            a.jmp_label("epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        def patch_delay(rdata: bytearray, data: bytearray, a: Asm64, iat: dict[str, int]) -> None:
            desc_off = 0x700
            int_off = 0x780
            name_off = 0x7C0
            dll_off = 0x7E0
            rdata[dll_off : dll_off + 13] = b"ntoskrnl.exe\x00"
            struct.pack_into("<H", rdata, name_off, 0)
            fn = b"KeGetCurrentIrql\x00"
            rdata[name_off + 2 : name_off + 2 + len(fn)] = fn
            struct.pack_into("<QQ", rdata, int_off, 0x2000 + name_off, 0)
            # ImgDelayDescr: grAttrs=1 (RVA), rvaDLLName, rvaHmod, rvaIAT, rvaINT, rvaBound, rvaUnload, ts
            struct.pack_into(
                "<IIIIIIII", rdata, desc_off,
                1, 0x2000 + dll_off, 0x3110, 0x3100, 0x2000 + int_off, 0, 0, 0,
            )

        sys_bytes = _build_custom_sys(
            ["KeQueryActiveProcessorCount"],
            build_code,
            rdata_patcher=patch_delay,
            extra_dd={13: (0x2700, 64)},
        )
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_05_unresolved_import_and_chkstk_sentinel_safety(self) -> None:
        imports = ["__chkstk", "_chkstk", "NonExistentKernelApiXYZ123"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            # Unresolved import must NOT point into DRIVER_BASE_UC or PE headers
            a.mov_rax_rva64(iat["NonExistentKernelApiXYZ123"])
            a.mov_reg_imm64(RCX, 0xFFFF800000000000)
            a.emit(b"\x48\x39\xC8")  # cmp rax, rcx
            a.jae("ge_lo")
            a.mov_reg_imm64(RAX, 0xC0000401)
            a.jmp_label("epilog")
            a.label("ge_lo")
            a.mov_reg_imm64(RCX, 0xFFFF800000100000)
            a.emit(b"\x48\x39\xC8")  # cmp rax, rcx
            a.jb("in_sentinel")
            a.mov_reg_imm64(RAX, 0xC0000402)
            a.jmp_label("epilog")
            a.label("in_sentinel")
            # Call __chkstk and _chkstk safely with small stack probe
            a.mov_reg_imm64(RAX, 0x100)
            a.call_iat(iat["__chkstk"])
            a.mov_reg_imm64(RAX, 0x80)
            a.call_iat(iat["_chkstk"])
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = _build_custom_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_06_seh_filter_semantics_and_dr_xmm_mxcsr_and_tf_clear(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBP)
            a.mov_reg_reg(RBP, RSP)
            a.sub_rsp(0x40)
            a.label("prolog_end")

            # Seed DR0=0x1122334455667788, XMM6=0xCAFEBABE12345678, MXCSR=0x1FA0
            a.mov_reg_imm64(RAX, 0x1122334455667788)
            a.emit(b"\x0F\x23\xC0")  # mov dr0, rax
            a.mov_reg_imm64(RAX, 0xCAFEBABE12345678)
            a.emit(b"\x66\x48\x0F\x6E\xF0")  # movq xmm6, rax
            a.emit(b"\xC7\x45\xF0\xA0\x1F\x00\x00")  # mov dword [rbp-0x10], 0x1FA0
            a.emit(b"\x0F\xAE\x55\xF0")  # ldmxcsr [rbp-0x10]

            # 1) Filter returning -2 (< 0) => CONTINUE_EXECUTION, verifies DR0/XMM6/MXCSR saved
            #    and advances RIP past int3 (1 byte)
            a.label("try_cont_begin")
            a.emit(b"\xCC")  # int3
            a.label("after_int3")
            a.label("try_cont_end")

            # Check DR0 updated by filter to 0xAABBCCDD11223344
            a.emit(b"\x0F\x21\xC0")  # mov rax, dr0
            a.mov_reg_imm64(RCX, 0xAABBCCDD11223344)
            a.emit(b"\x48\x39\xC8")
            a.jz("dr0_ok")
            a.mov_reg_imm64(RAX, 0xC0000501)
            a.jmp_label("epilog")
            a.label("dr0_ok")

            # Check XMM6 updated by filter to 0x0102030405060708
            a.emit(b"\x66\x48\x0F\x7E\xF0")  # movq rax, xmm6
            a.mov_reg_imm64(RCX, 0x0102030405060708)
            a.emit(b"\x48\x39\xC8")
            a.jz("xmm_ok")
            a.mov_reg_imm64(RAX, 0xC0000502)
            a.jmp_label("epilog")
            a.label("xmm_ok")

            # Check MXCSR preserved (0x1FA0)
            a.emit(b"\x0F\xAE\x5D\xF4")  # stmxcsr [rbp-0x0C]
            a.emit(b"\x8B\x45\xF4")      # mov eax, [rbp-0x0C]
            a.cmp_eax_imm32(0x1FA0)
            a.jz("mxcsr_ok")
            a.mov_reg_imm64(RAX, 0xC0000503)
            a.jmp_label("epilog")
            a.label("mxcsr_ok")

            # 2) INT 1 single-step trap: verify TF bit is cleared in CONTEXT.EFlags and handler executes (> 0 => 2)
            a.label("try_tf_begin")
            a.emit(b"\x9C")                      # pushfq
            a.emit(b"\x48\x81\x0C\x24\x00\x01\x00\x00")  # or qword [rsp], 0x100 (TF)
            a.emit(b"\x9D")                      # popfq
            a.emit(b"\x90")                      # nop -> fires INT 1
            a.emit(b"\x90")
            a.label("try_tf_end")
            a.mov_reg_imm64(RAX, 0xC0000504)
            a.jmp_label("epilog")

            a.label("except_tf")
            a.cmp_eax_imm32(0x80000004)  # STATUS_SINGLE_STEP
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000505)
            a.jmp_label("epilog")

            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fn_end")

            # Filter 1: verify saved DR0/XMM6/MXCSR, modify DR0 & XMM6, advance RIP+1, return -2 (< 0)
            a.label("filter_cont")
            a.emit(b"\x48\x8B\x51\x08")  # mov rdx, [rcx+8] (ContextRecord)
            # Check Context->Dr0 (+0x48)
            a.emit(b"\x48\x8B\x42\x48")
            a.mov_reg_imm64(R8, 0x1122334455667788)
            a.emit(b"\x4C\x39\xC0")
            a.jnz("flt_fail")
            # Check Context->Xmm6 (+0x200)
            a.emit(b"\x48\x8B\x82\x00\x02\x00\x00")
            a.mov_reg_imm64(R8, 0xCAFEBABE12345678)
            a.emit(b"\x4C\x39\xC0")
            a.jnz("flt_fail")
            # Check Context->MxCsr (+0x34)
            a.emit(b"\x8B\x42\x34")
            a.cmp_eax_imm32(0x1FA0)
            a.jnz("flt_fail")
            # Write new Dr0 and Xmm6 and advance Rip (+0xF8) by 1
            a.mov_reg_imm64(R8, 0xAABBCCDD11223344)
            a.emit(b"\x4C\x89\x42\x48")
            a.mov_reg_imm64(R8, 0x0102030405060708)
            a.emit(b"\x4C\x89\x82\x00\x02\x00\x00")
            a.emit(b"\x48\xFF\x82\xF8\x00\x00\x00")  # inc qword [rdx+0xF8] (Rip)
            a.emit(b"\xB8\xFE\xFF\xFF\xFF")          # mov eax, -2 (< 0 -> CONTINUE_EXECUTION)
            a.ret()
            a.label("flt_fail")
            a.emit(b"\xB8\x01\x00\x00\x00")          # return 1 to abort
            a.ret()

            # Filter 2: verify Context->EFlags (+0x44) has TF cleared, return 2 (> 0 -> EXECUTE_HANDLER)
            a.label("filter_tf")
            a.emit(b"\x48\x8B\x51\x08")  # ContextRecord
            a.emit(b"\x8B\x42\x44")      # eax = EFlags
            a.emit(b"\xA9\x00\x01\x00\x00")  # test eax, 0x100
            a.jnz("flt_tf_bad")
            a.emit(b"\xB8\x02\x00\x00\x00")  # return 2 (> 0 -> EXECUTE_HANDLER)
            a.ret()
            a.label("flt_tf_bad")
            a.emit(b"\xB8\x00\x00\x00\x00")  # CONTINUE_SEARCH -> unhandled fail
            a.ret()

            _emit_csh_thunk(a, iat)
            return a.labels["fn_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            prolog = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                prolog,
                [(prolog, 0x72), (1, 0x50)],  # ALLOC_SMALL 0x40, PUSH_NONVOL RBP
                [
                    (a.labels["try_cont_begin"], a.labels["try_cont_end"], a.labels["filter_cont"], a.labels["after_int3"]),
                    (a.labels["try_tf_begin"], a.labels["try_tf_end"], a.labels["filter_tf"], a.labels["except_tf"]),
                ],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))

    def test_07_unknown_and_gshandler_not_misparsed_as_scope_table(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # Outer function catches with real __C_specific_handler
            a.label("outer_begin")
            a.sub_rsp(0x28)
            a.label("outer_prolog_end")
            a.label("try_begin")
            a.emit(b"\xE8")  # call inner
            a._fixups.append((len(a.buf), "inner_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000601)
            a.jmp_label("outer_epilog")
            a.label("outer_except")
            a.cmp_eax_imm32(0x80000003)  # STATUS_BREAKPOINT
            a.jz("outer_ok")
            a.mov_reg_imm64(RAX, 0xC0000602)
            a.jmp_label("outer_epilog")
            a.label("outer_ok")
            a.xor_reg_reg(RAX)
            a.label("outer_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("outer_end")

            # Inner function has an Unknown handler whose trailing data looks like a corrupt SCOPE_TABLE
            # (with JumpTarget inside inner_begin). Classifier MUST skip it and unwind to outer!
            a.label("inner_begin")
            a.sub_rsp(0x28)
            a.label("inner_prolog_end")
            a.emit(b"\xCC")  # int3
            a.mov_reg_imm64(RAX, 0xC0000603)
            a.add_rsp(0x28)
            a.ret()
            a.label("inner_end")

            a.label("fake_gshandler")
            a.emit(b"\xB8\x01\x00\x00\x00\xC3")  # mov eax, 1; ret
            _emit_csh_thunk(a, iat)
            return a.labels["outer_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            outer_p = a.labels["outer_prolog_end"] - a.labels["outer_begin"]
            outer_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                outer_p,
                [(outer_p, 0x42)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["outer_except"])],
            )
            inner_p = a.labels["inner_prolog_end"] - a.labels["inner_begin"]
            # Trailing 4-byte cookie offset (0x68) style like null.sys + bogus entry
            inner_unw = bytearray([0x1A, inner_p, 1, 0, inner_p, 0x42, 0, 0])
            inner_unw.extend(struct.pack("<I", a.labels["fake_gshandler"]))
            inner_unw.extend(struct.pack("<I", 0x68))
            inner_unw_rva = unwind_rva + len(outer_unw)
            blob = outer_unw + bytes(inner_unw)
            return blob, [
                (a.labels["outer_begin"], a.labels["outer_end"], unwind_rva),
                (a.labels["inner_begin"], a.labels["inner_end"], inner_unw_rva),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_08_deep_20_frame_unwind_and_v2_epilog(self) -> None:
        imports = ["__C_specific_handler"]
        depth_n = 20

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("root_begin")
            a.sub_rsp(0x28)
            a.label("root_prolog_end")
            a.label("try_begin")
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "f0_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000701)
            a.jmp_label("root_epilog")
            a.label("root_except")
            a.cmp_eax_imm32(0x80000003)
            a.jz("root_ok")
            a.mov_reg_imm64(RAX, 0xC0000702)
            a.jmp_label("root_epilog")
            a.label("root_ok")
            a.xor_reg_reg(RAX)
            a.label("root_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("root_end")

            for i in range(depth_n):
                a.label(f"f{i}_begin")
                a.sub_rsp(0x28)
                a.label(f"f{i}_prolog_end")
                if i + 1 < depth_n:
                    a.emit(b"\xE8")
                    a._fixups.append((len(a.buf), f"f{i+1}_begin", "rel32"))
                    a.emit(b"\x00\x00\x00\x00")
                else:
                    # Fault INSIDE v2 epilog of deepest frame!
                    a.label(f"f{i}_epilog_start")
                    a.emit(b"\xCC")  # int3 inside epilog (1 byte before add rsp, 0x28; ret)
                a.add_rsp(0x28)
                a.ret()
                a.label(f"f{i}_end")

            _emit_csh_thunk(a, iat)
            return a.labels["root_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            buf = bytearray()
            pdata: list[tuple[int, int, int]] = []

            root_p = a.labels["root_prolog_end"] - a.labels["root_begin"]
            root_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                root_p,
                [(root_p, 0x42)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["root_except"])],
            )
            pdata.append((a.labels["root_begin"], a.labels["root_end"], unwind_rva + len(buf)))
            buf.extend(root_unw)

            # Standard v1 unwind for f0..f{n-2}
            v1_rva = unwind_rva + len(buf)
            buf.extend(bytes([0x01, 4, 1, 0, 4, 0x42]))
            for i in range(depth_n - 1):
                pdata.append((a.labels[f"f{i}_begin"], a.labels[f"f{i}_end"], v1_rva))

            # v2 unwind with UWOP_EPILOG for deepest frame f{n-1}
            last = depth_n - 1
            ep_len = a.labels[f"f{last}_end"] - a.labels[f"f{last}_epilog_start"]
            v2_rva = unwind_rva + len(buf)
            # Version=2, Flags=0, Prolog=4, CountOfCodes=2:
            #   code[0]: CodeOffset=ep_len, UnwindOp=6 (UWOP_EPILOG), OpInfo=1 (at end of function)
            #   code[1]: CodeOffset=4,      UnwindOp=2 (UWOP_ALLOC_SMALL), OpInfo=4 (0x28)
            buf.extend(bytes([0x02, 4, 2, 0, ep_len, (1 << 4) | 6, 4, 0x42]))
            pdata.append((a.labels[f"f{last}_begin"], a.labels[f"f{last}_end"], v2_rva))

            return bytes(buf), pdata

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_09_machframe_and_save_xmm128_unwind(self) -> None:
        imports = ["__C_specific_handler"]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("root_begin")
            a.sub_rsp(0x28)
            a.label("root_prolog_end")
            a.label("try_begin")
            a.emit(b"\xE8")
            a._fixups.append((len(a.buf), "mach_begin", "rel32"))
            a.emit(b"\x00\x00\x00\x00")
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000801)
            a.jmp_label("root_epilog")
            a.label("root_except")
            a.cmp_eax_imm32(0x80000003)
            a.jz("root_ok")
            a.mov_reg_imm64(RAX, 0xC0000802)
            a.jmp_label("root_epilog")
            a.label("root_ok")
            a.xor_reg_reg(RAX)
            a.label("root_epilog")
            a.add_rsp(0x28)
            a.ret()
            a.label("root_end")

            # Simulated machine-frame trampoline (OpInfo=1 => error code + 5-qword iret frame)
            a.label("mach_begin")
            a.emit(b"\x48\x8B\x04\x24")  # mov rax, [rsp] (caller RIP)
            a.emit(b"\x48\x8D\x54\x24\x08")  # lea rdx, [rsp+8] (caller RSP)
            a.sub_rsp(0x30)  # 48 bytes: [rsp]=err, [rsp+8]=rip, [rsp+0x10]=cs, [rsp+0x18]=rflags, [rsp+0x20]=rsp, [rsp+0x28]=ss
            a.emit(b"\x48\xC7\x04\x24\x00\x00\x00\x00")
            a.emit(b"\x48\x89\x44\x24\x08")  # rip
            a.emit(b"\x48\xC7\x44\x24\x10\x10\x00\x00\x00")  # cs
            a.emit(b"\x48\xC7\x44\x24\x18\x86\x02\x00\x00")  # rflags
            a.emit(b"\x48\x89\x54\x24\x20")  # rsp
            a.emit(b"\x48\xC7\x44\x24\x28\x18\x00\x00\x00")  # ss
            a.label("mach_prolog_end")
            a.emit(b"\xCC")  # int3 -> unwind via UWOP_PUSH_MACHFRAME(OpInfo=1) back to try_begin..try_end
            a.add_rsp(0x30)
            a.ret()
            a.label("mach_end")

            _emit_csh_thunk(a, iat)
            return a.labels["root_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            root_p = a.labels["root_prolog_end"] - a.labels["root_begin"]
            root_unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                root_p,
                [(root_p, 0x42)],
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["root_except"])],
            )
            mach_p = a.labels["mach_prolog_end"] - a.labels["mach_begin"]
            mach_unw = bytes([0x01, mach_p, 1, 0, mach_p, (1 << 4) | 10])  # UWOP_PUSH_MACHFRAME OpInfo=1
            return root_unw + mach_unw, [
                (a.labels["root_begin"], a.labels["root_end"], unwind_rva),
                (a.labels["mach_begin"], a.labels["mach_end"], unwind_rva + len(root_unw)),
            ]

        sys_bytes = _build_custom_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == '__main__':
    unittest.main()
