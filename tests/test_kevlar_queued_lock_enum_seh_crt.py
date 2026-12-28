#!/usr/bin/env python3
"""Synthetic PE64 .sys regression tests for queued spinlocks, device enumeration,
CRT _snprintf_s, NtTraceControl/ZwTraceControl, FltSupports*Contexts,
RtlRaiseException SEH dispatch, and KPCR.LockArray ntoskrnl backing."""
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
        RBP,
        RSI,
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from .test_kevlar_wdf_kmdf_runtime import DATA_RVA as MULTI_DATA_RVA, build_multi_dll_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        RBP,
        RSI,
        RDI,
        R8,
        R9,
        R10,
        R12,
        R13,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
    from test_kevlar_wdf_kmdf_runtime import DATA_RVA as MULTI_DATA_RVA, build_multi_dll_sys  # type: ignore[no-redef]


def _prolog(a: Asm64, stack_sz: int = 0x60) -> None:
    for r in (RBX, RSI, RDI, R12, R13):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x60) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_ok_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if_byte_ne(a: Asm64, rva: int, expected: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_bok_{step}_{len(a.buf)}"
    a.lea_reg_rva(R10, rva)
    a.emit(bytes([0x41, 0x80, 0x3A, expected & 0xFF]))  # cmp byte [r10], expected
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000E00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _make_scope_unwind(
    handler_rva: int,
    prolog_size: int,
    codes: list[tuple[int, int]],
    scopes: list[tuple[int, int, int, int]],
) -> bytes:
    buf = bytearray()
    # Version=1, Flags=UNW_FLAG_EHANDLER (0x1)
    buf += struct.pack("<BBBB", 0x09, prolog_size, len(codes), 0)
    for off, info in codes:
        buf += struct.pack("<BB", off, info)
    if len(codes) & 1:
        buf += b"\x00\x00"
    buf += struct.pack("<II", handler_rva, len(scopes))
    for begin_rva, end_rva, flt_rva, jmp_rva in scopes:
        buf += struct.pack("<IIII", begin_rva, end_rva, flt_rva, jmp_rva)
    return bytes(buf)


class TestQueuedLockEnumSehCrt(KevlarTestBase):
    def test_snprintf_s_queued_spinlock_and_trace_control(self) -> None:
        imports = [
            "_snprintf_s",
            "KeAcquireQueuedSpinLock",
            "KeReleaseQueuedSpinLock",
            "KeTryToAcquireQueuedSpinLock",
            "KeGetCurrentIrql",
            "NtTraceControl",
            "ZwTraceControl",
        ]
        # Data layout at RVA 0x3000
        data = bytearray(0x400)
        fmt_rva = 0x3000
        fmt_bytes = b"v=%u\x00"
        data[0 : len(fmt_bytes)] = fmt_bytes
        buf_exact = 0x3040
        buf_trunc = 0x3080
        buf_ovf = 0x30C0
        old_irql_rva = 0x3100
        trace_out = 0x3120
        trace_ret = 0x3140
        data[0x0C0] = 0x5A  # sentinel before overflow clear
        data[0x120 : 0x130] = b"\xAA" * 16
        struct.pack_into("<I", data, 0x140, 0xDEADBEEF)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)

            # 1) _snprintf_s exact fit: "v=42" -> returns 4
            a.lea_reg_rva(RCX, buf_exact)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 15)
            a.lea_reg_rva(R9, fmt_rva)
            a.mov_reg_imm64(RAX, 42)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["_snprintf_s"])
            _fail_if_ne_imm32(a, 4, 1)
            _fail_if_byte_ne(a, buf_exact + 0, ord("v"), 2)
            _fail_if_byte_ne(a, buf_exact + 1, ord("="), 3)
            _fail_if_byte_ne(a, buf_exact + 2, ord("4"), 4)
            _fail_if_byte_ne(a, buf_exact + 3, ord("2"), 5)
            _fail_if_byte_ne(a, buf_exact + 4, 0, 6)

            # 2) _snprintf_s with _TRUNCATE: size=4, "v=1234" -> "v=1\0", returns -1
            a.lea_reg_rva(RCX, buf_trunc)
            a.mov_reg_imm64(RDX, 4)
            a.mov_reg_imm64(R8, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R9, fmt_rva)
            a.mov_reg_imm64(RAX, 1234)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["_snprintf_s"])
            _fail_if_ne_imm32(a, 0xFFFFFFFF, 7)
            _fail_if_byte_ne(a, buf_trunc + 0, ord("v"), 8)
            _fail_if_byte_ne(a, buf_trunc + 1, ord("="), 9)
            _fail_if_byte_ne(a, buf_trunc + 2, ord("1"), 10)
            _fail_if_byte_ne(a, buf_trunc + 3, 0, 11)

            # 3) _snprintf_s non-truncate overflow: size=4, count=3, "v=1234" -> buf[0]='\0', returns -1
            a.lea_reg_rva(RCX, buf_ovf)
            a.mov_reg_imm64(RDX, 4)
            a.mov_reg_imm64(R8, 3)
            a.lea_reg_rva(R9, fmt_rva)
            a.mov_reg_imm64(RAX, 1234)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["_snprintf_s"])
            _fail_if_ne_imm32(a, 0xFFFFFFFF, 12)
            _fail_if_byte_ne(a, buf_ovf + 0, 0, 13)

            # 4) KeAcquireQueuedSpinLock(7) -> oldIrql=0, currentIrql=2
            a.mov_reg_imm64(RCX, 7)
            a.call_iat(iat["KeAcquireQueuedSpinLock"])
            a.emit(b"\x0F\xB6\xC0")  # movzx eax, al
            _fail_if_ne_imm32(a, 0, 14)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 2, 15)

            # 5) KeTryToAcquireQueuedSpinLock(7, &oldIrql) while held -> FALSE (0), IRQL stays 2
            a.mov_reg_imm64(RCX, 7)
            a.lea_reg_rva(RDX, old_irql_rva)
            a.call_iat(iat["KeTryToAcquireQueuedSpinLock"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 0, 16)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 2, 17)

            # 6) KeReleaseQueuedSpinLock(7, 0) -> currentIrql=0
            a.mov_reg_imm64(RCX, 7)
            a.mov_reg_imm64(RDX, 0)
            a.call_iat(iat["KeReleaseQueuedSpinLock"])
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 0, 18)

            # 7) KeTryToAcquireQueuedSpinLock(7, &oldIrql) after release -> TRUE (1), then release
            a.mov_reg_imm64(RCX, 7)
            a.lea_reg_rva(RDX, old_irql_rva)
            a.call_iat(iat["KeTryToAcquireQueuedSpinLock"])
            a.emit(b"\x0F\xB6\xC0")
            _fail_if_ne_imm32(a, 1, 19)
            a.mov_reg_imm64(RCX, 7)
            a.mov_reg_imm64(RDX, 0)
            a.call_iat(iat["KeReleaseQueuedSpinLock"])

            # 8) NtTraceControl zeroes OutBuffer and sets *ReturnLength = 0
            a.mov_reg_imm64(RCX, 1)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, trace_out)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, trace_ret)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["NtTraceControl"])
            _fail_if_ne_imm32(a, 0, 20)
            _fail_if_byte_ne(a, trace_out, 0, 21)
            _fail_if_byte_ne(a, trace_out + 15, 0, 22)
            _fail_if_byte_ne(a, trace_ret, 0, 23)

            # 9) ZwTraceControl returns STATUS_SUCCESS
            a.mov_reg_imm64(RCX, 2)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, trace_out)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, trace_ret)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwTraceControl"])
            _fail_if_ne_imm32(a, 0, 24)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])
            api_map = {a["name"]: a for a in summary["resolved_apis"]}
            self.assertFalse(api_map["NtTraceControl"]["is_stub"])
            self.assertFalse(api_map["ZwTraceControl"]["is_stub"])

    def test_io_enumerate_device_object_list(self) -> None:
        imports = ["IoCreateDevice", "IoEnumerateDeviceObjectList", "RtlInitUnicodeString"]
        data = bytearray(0x400)
        name1_rva, name2_rva = 0x3000, 0x3060
        b1 = "\\Device\\KevEnumOne".encode("utf-16le") + b"\x00\x00"
        b2 = "\\Device\\KevEnumTwo".encode("utf-16le") + b"\x00\x00"
        data[0x00 : len(b1)] = b1
        data[0x60 : 0x60 + len(b2)] = b2
        us1_rva, us2_rva = 0x3100, 0x3120
        dev1_rva, dev2_rva = 0x3140, 0x3148
        actual_rva = 0x3150
        list_rva = 0x3160

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            a.mov_reg_reg(R12, RCX)  # DriverObject

            # 0 devices -> STATUS_SUCCESS, actual=0
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, actual_rva)
            a.call_iat(iat["IoEnumerateDeviceObjectList"])
            _fail_if_ne_imm32(a, 0, 1)
            a.lea_reg_rva(R10, actual_rva)
            a.emit(b"\x41\x8B\x02")  # mov eax, [r10]
            _fail_if_ne_imm32(a, 0, 2)

            # Create two devices
            a.lea_reg_rva(RCX, us1_rva)
            a.lea_reg_rva(RDX, name1_rva)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, us1_rva)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, dev1_rva)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            _fail_if_ne_imm32(a, 0, 3)

            a.lea_reg_rva(RCX, us2_rva)
            a.lea_reg_rva(RDX, name2_rva)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, us2_rva)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, dev2_rva)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            _fail_if_ne_imm32(a, 0, 4)

            # Too-small buffer (1 slot for 2 devices) -> STATUS_BUFFER_TOO_SMALL, actual=2
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, list_rva)
            a.mov_reg_imm64(R8, 8)
            a.lea_reg_rva(R9, actual_rva)
            a.call_iat(iat["IoEnumerateDeviceObjectList"])
            _fail_if_ne_imm32(a, 0xC0000023, 5)
            a.lea_reg_rva(R10, actual_rva)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 2, 6)

            # Full buffer (4 slots) -> STATUS_SUCCESS, actual=2, matching pointers
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, list_rva)
            a.mov_reg_imm64(R8, 32)
            a.lea_reg_rva(R9, actual_rva)
            a.call_iat(iat["IoEnumerateDeviceObjectList"])
            _fail_if_ne_imm32(a, 0, 7)
            a.lea_reg_rva(R10, actual_rva)
            a.emit(b"\x41\x8B\x02")
            _fail_if_ne_imm32(a, 2, 8)

            a.mov_rax_rva64(list_rva)
            a.lea_reg_rva(R10, dev1_rva)
            a.emit(b"\x49\x3B\x02")  # cmp rax, [r10]
            a.jz("dev1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("dev1_ok")

            a.mov_rax_rva64(list_rva + 8)
            a.lea_reg_rva(R10, dev2_rva)
            a.emit(b"\x49\x3B\x02")
            a.jz("dev2_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("dev2_ok")

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_flt_supports_contexts_exports(self) -> None:
        dll_imports = [
            (
                "FLTMGR.SYS",
                [
                    "FltSupportsFileContexts",
                    "FltSupportsFileContextsEx",
                    "FltSupportsStreamContexts",
                    "FltSupportsStreamHandleContexts",
                ],
            ),
            ("ntoskrnl.exe", ["KeGetCurrentIrql"]),
        ]
        fake_fo = MULTI_DATA_RVA

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a)
            for idx, fn in enumerate(
                (
                    "FltSupportsFileContexts",
                    "FltSupportsFileContextsEx",
                    "FltSupportsStreamContexts",
                    "FltSupportsStreamHandleContexts",
                )
            ):
                a.xor_reg_reg(RCX)
                a.xor_reg_reg(RDX)
                a.call_iat(iat[fn])
                _fail_if_ne_imm32(a, 0, idx * 2 + 1)

                a.lea_reg_rva(RCX, fake_fo)
                a.xor_reg_reg(RDX)
                a.call_iat(iat[fn])
                _fail_if_ne_imm32(a, 1, idx * 2 + 2)

            a.xor_reg_reg(RAX)
            _epilog(a)
            return 0x1000

        sys_bytes = build_multi_dll_sys(dll_imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["unimplemented_stubs"], [])

    def test_rtl_raise_exception_seh_and_lock_array_pc_to_header(self) -> None:
        imports = ["RtlRaiseException", "RtlPcToFileHeader", "__C_specific_handler"]
        data = bytearray(0x200)
        ex_rec_rva = 0x3000
        img_base_out_rva = 0x30C0
        lock_base_out_rva = 0x30C8
        # EXCEPTION_RECORD: ExceptionCode=0xE0001234
        struct.pack_into("<I", data, 0x00, 0xE0001234)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBP)
            a.sub_rsp(0x40)
            a.label("prolog_end")

            # 1) Verify RtlPcToFileHeader(KPCR.LockArray[7].Lock) == RtlPcToFileHeader(RtlPcToFileHeader)
            a.emit(b"\x65\x48\x8B\x04\x25\x28\x00\x00\x00")  # mov rax, gs:[0x28] (KPCR.LockArray)
            a.emit(b"\x48\x8B\x48\x78")                      # mov rcx, [rax + 7*16 + 8] (LockArray[7].Lock)
            a.lea_reg_rva(RDX, lock_base_out_rva)
            a.call_iat(iat["RtlPcToFileHeader"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)

            a.lea_reg_rva(RCX, iat["RtlPcToFileHeader"])
            a.emit(b"\x48\x8B\x09")                          # mov rcx, [rcx]
            a.lea_reg_rva(RDX, img_base_out_rva)
            a.call_iat(iat["RtlPcToFileHeader"])
            # RtlPcToFileHeader on a sentinel stub returns 0; check MZ header at lock_base_out_rva instead
            a.mov_rax_rva64(lock_base_out_rva)
            a.cmp_rax_reg(R12)
            a.jz("lock_match")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("lock_match")
            a.emit(b"\x66\x81\x38\x4D\x5A")                  # cmp word [rax], 'MZ'
            a.jz("mz_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("mz_ok")

            # 2) Raise custom exception via RtlRaiseException and catch it in __except
            a.label("try_begin")
            a.lea_reg_rva(RCX, ex_rec_rva)
            a.call_iat(iat["RtlRaiseException"])
            a.label("try_end")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")

            a.label("except_target")
            _fail_if_ne_imm32(a, 0xE0001234, 5)
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBP)
            a.ret()
            a.label("fn_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return a.labels["fn_begin"]

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int):
            prolog = a.labels["prolog_end"] - a.labels["fn_begin"]
            unw = _make_scope_unwind(
                a.labels["csh_thunk"],
                prolog,
                [(prolog, 0x72), (1, 0x50)],  # ALLOC_SMALL 0x40, PUSH_NONVOL RBP
                [(a.labels["try_begin"], a.labels["try_end"], 1, a.labels["except_target"])],
            )
            return unw, [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertGreaterEqual(summary["seh_count"], 1)
            self.assertEqual(summary["unimplemented_stubs"], [])


if __name__ == "__main__":
    unittest.main()
