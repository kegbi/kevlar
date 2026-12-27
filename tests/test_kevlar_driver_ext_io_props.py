#!/usr/bin/env python3
"""Unit tests for KEVLAR WDM driver object extensions, sync call driver, IoCreateFile, stack/activity IDs, device interface properties, and Ke/Ps/Ob helpers."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _init_us(a: Asm64, iat: dict[str, int], us_rva: int, str_rva: int) -> None:
    a.lea_reg_rva(RCX, us_rva)
    a.lea_reg_rva(RDX, str_rva)
    a.call_iat(iat["RtlInitUnicodeString"])


def _sib(base: int) -> bytes:
    return b"\x24" if (base & 7) == 4 else b""


def _ld64(a: Asm64, dst: int, base: int, disp: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0)
    a.emit(bytes([rex, 0x8B, 0x80 | ((dst & 7) << 3) | (base & 7)]) + _sib(base) + struct.pack("<i", disp))


def _st64(a: Asm64, base: int, disp: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if base >= 8 else 0)
    a.emit(bytes([rex, 0x89, 0x80 | ((src & 7) << 3) | (base & 7)]) + _sib(base) + struct.pack("<i", disp))


def _st32i(a: Asm64, base: int, disp: int, imm32: int) -> None:
    pfx = bytes([0x41, 0xC7, 0x80 | (base & 7)]) if base >= 8 else bytes([0xC7, 0x80 | base])
    a.emit(pfx + _sib(base) + struct.pack("<iI", disp, imm32 & 0xFFFFFFFF))


def _st8i(a: Asm64, base: int, disp: int, imm8: int) -> None:
    pfx = bytes([0x41, 0xC6, 0x80 | (base & 7)]) if base >= 8 else bytes([0xC6, 0x80 | base])
    a.emit(pfx + _sib(base) + struct.pack("<iB", disp, imm8 & 0xFF))


def _st_rva32(a: Asm64, rva: int) -> None:
    a.emit(b"\x89\x05" + struct.pack("<i", rva - (a.rva + 6)))


def _ld_rva32(a: Asm64, rva: int) -> None:
    a.emit(b"\x8B\x05" + struct.pack("<i", rva - (a.rva + 6)))


def _ld_gs64(a: Asm64, disp: int) -> None:
    a.emit(b"\x65\x48\x8B\x04\x25" + struct.pack("<I", disp & 0xFFFFFFFF))


def _eq32(a: Asm64, val: int, step: int, epilog: str) -> None:
    ok = f"_ok32_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(val & 0xFFFFFFFF)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0001000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _eq64(a: Asm64, val: int, step: int, epilog: str) -> None:
    ok = f"_ok64_{step}_{len(a.buf)}"
    a.mov_reg_imm64(R15, val & 0xFFFFFFFFFFFFFFFF)
    a.cmp_rax_reg(R15)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0002000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _eq_reg(a: Asm64, other: int, step: int, epilog: str) -> None:
    ok = f"_okr_{step}_{len(a.buf)}"
    a.cmp_rax_reg(other)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0003000 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _zero_stk(a: Asm64, offs: tuple[int, ...]) -> None:
    a.xor_reg_reg(RAX)
    for off in offs:
        a.mov_rsp_off_reg(off, RAX)


def _create_dev(a: Asm64, iat: dict[str, int], drv_reg: int, us_rva: int, out_rva: int) -> None:
    a.mov_reg_reg(RCX, drv_reg)
    a.xor_reg_reg(RDX)
    a.lea_reg_rva(R8, us_rva)
    a.mov_reg_imm64(R9, 0x22)
    _zero_stk(a, (0x20, 0x28))
    a.lea_reg_rva(RAX, out_rva)
    a.mov_rsp_off_reg(0x30, RAX)
    a.call_iat(iat["IoCreateDevice"])


def _call_create_file(
    a: Asm64, iat_slot: int, h_rva: int, oa_rva: int, isb_rva: int,
    disp: int = 1, file_type: int = 0, hint_reg: int | None = None,
) -> None:
    a.lea_reg_rva(RCX, h_rva)
    a.mov_reg_imm64(RDX, 0xC0100080)
    a.lea_reg_rva(R8, oa_rva)
    a.lea_reg_rva(R9, isb_rva)
    _zero_stk(a, (0x20, 0x28, 0x30, 0x40, 0x48, 0x50, 0x60, 0x68))
    a.mov_reg_imm64(RAX, disp)
    a.mov_rsp_off_reg(0x38, RAX)
    a.mov_reg_imm64(RAX, file_type)
    a.mov_rsp_off_reg(0x58, RAX)
    if hint_reg is not None:
        a.mov_rsp_off_reg(0x70, hint_reg)
    a.call_iat(iat_slot)


def _call_set_prop(
    a: Asm64, iat_slot: int, us_rva: int, key_rva: int,
    flags: int, ptype: int, size: int, data_rva: int | None,
) -> None:
    a.lea_reg_rva(RCX, us_rva)
    a.lea_reg_rva(RDX, key_rva)
    a.xor_reg_reg(R8)
    a.mov_reg_imm64(R9, flags)
    a.mov_reg_imm64(RAX, ptype)
    a.mov_rsp_off_reg(0x20, RAX)
    a.mov_reg_imm64(RAX, size)
    a.mov_rsp_off_reg(0x28, RAX)
    if data_rva is None:
        a.xor_reg_reg(RAX)
    else:
        a.lea_reg_rva(RAX, data_rva)
    a.mov_rsp_off_reg(0x30, RAX)
    a.call_iat(iat_slot)


def _call_get_prop(
    a: Asm64, iat_slot: int, us_rva: int, key_rva: int,
    flags: int, size: int, data_rva: int | None, req_rva: int, type_rva: int,
) -> None:
    a.lea_reg_rva(RCX, us_rva)
    a.lea_reg_rva(RDX, key_rva)
    a.xor_reg_reg(R8)
    a.mov_reg_imm64(R9, flags)
    a.mov_reg_imm64(RAX, size)
    a.mov_rsp_off_reg(0x20, RAX)
    if data_rva is None:
        a.xor_reg_reg(RAX)
    else:
        a.lea_reg_rva(RAX, data_rva)
    a.mov_rsp_off_reg(0x28, RAX)
    a.lea_reg_rva(RAX, req_rva)
    a.mov_rsp_off_reg(0x30, RAX)
    a.lea_reg_rva(RAX, type_rva)
    a.mov_rsp_off_reg(0x38, RAX)
    a.call_iat(iat_slot)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarDriverExtIoProps(KevlarTestBase):
    def _exec(self, name: str, imports: list[str], build_fn, data: bytearray) -> None:
        sys_bytes = build_synthetic_sys(imports, build_fn, data_blob=bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_ext_") as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, driver_name=name)
            self.assertTrue(summary["driver_entry_completed"], json.dumps(summary, indent=2))
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_driver_object_extension_roundtrip_and_chaining(self) -> None:
        imports = ["IoAllocateDriverObjectExtension", "IoGetDriverObjectExtension"]
        # 0x000 FakeDrvObj2 (DriverExtension==NULL), 0x180..0x198 outs, 0x1A0/1A8/1B0 keys
        data = bytearray(0x400)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            for r in (RBX, R12, R13, R14, R15):
                a.push_reg(r)
            a.sub_rsp(0x30)
            a.mov_reg_reg(R12, RCX)

            # Allocate key1 (0x40) on real DriverObject
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31A0)
            a.mov_reg_imm64(R8, 0x40)
            a.lea_reg_rva(R9, 0x3180)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3180)
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_imm64(RCX, 0x1122334455667788)
            _st64(a, R13, 0, RCX)

            # Duplicate key1 -> 0xC0000035 and *OutDup == 0
            a.mov_reg_imm64(RAX, 0xDEADBEEFDEADBEEF)
            a.mov_rva64_rax(0x3198)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31A0)
            a.mov_reg_imm64(R8, 0x40)
            a.lea_reg_rva(R9, 0x3198)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            _eq32(a, 0xC0000035, 3, "epilog")
            a.mov_rax_rva64(0x3198)
            _eq64(a, 0, 4, "epilog")

            # Independent key2 (0x20)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31A8)
            a.mov_reg_imm64(R8, 0x20)
            a.lea_reg_rva(R9, 0x3188)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3188)
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(R14, RAX)

            # Roundtrip lookups + miss
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31A0)
            a.call_iat(iat["IoGetDriverObjectExtension"])
            _eq_reg(a, R13, 7, "epilog")
            _ld64(a, RAX, R13, 0)
            _eq64(a, 0x1122334455667788, 8, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31A8)
            a.call_iat(iat["IoGetDriverObjectExtension"])
            _eq_reg(a, R14, 9, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31B0)
            a.call_iat(iat["IoGetDriverObjectExtension"])
            _eq64(a, 0, 10, "epilog")

            # Verify DriverExtension+0x28 chaining (head=key2 -> next=key1)
            _ld64(a, RAX, R12, 0x30)
            a.test_rax_rax()
            a.jz("skip_chain")
            _ld64(a, RBX, RAX, 0x28)
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(11, "epilog")
            a.emit(b"\x48\x8D\x43\x10")
            _eq_reg(a, R14, 12, "epilog")
            _ld64(a, RBX, RBX, 0x00)
            a.mov_reg_reg(RAX, RBX)
            a.fail_if_zero(13, "epilog")
            a.emit(b"\x48\x8D\x43\x10")
            _eq_reg(a, R13, 14, "epilog")
            a.label("skip_chain")

            # Oversized (>0x10000000) -> 0xC000009A
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, 0x31B0)
            a.mov_reg_imm64(R8, 0x10000001)
            a.lea_reg_rva(R9, 0x3198)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            _eq32(a, 0xC000009A, 15, "epilog")

            # Fake DriverObject with DriverExtension == NULL
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x31B0)
            a.mov_reg_imm64(R8, 0x18)
            a.lea_reg_rva(R9, 0x3190)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(0x3190)
            a.fail_if_zero(17, "epilog")
            a.mov_reg_reg(R13, RAX)

            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x31B0)
            a.call_iat(iat["IoGetDriverObjectExtension"])
            _eq_reg(a, R13, 18, "epilog")

            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x31B0)
            a.mov_reg_imm64(R8, 0x18)
            a.lea_reg_rva(R9, 0x3198)
            a.call_iat(iat["IoAllocateDriverObjectExtension"])
            _eq32(a, 0xC0000035, 19, "epilog")
            a.mov_rax_rva64(0x3198)
            _eq64(a, 0, 20, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30)
            for r in (R15, R14, R13, R12, RBX):
                a.pop_reg(r)
            a.ret()
            return 0x1000

        self._exec("drv_ext.sys", imports, build, data)

    def test_synchronous_call_driver_sync_async_and_invalid(self) -> None:
        imports = [
            "RtlInitUnicodeString", "IoCreateDevice", "IoDeleteDevice",
            "IoAllocateIrp", "IoFreeIrp", "IoSynchronousCallDriver",
            "IofCompleteRequest", "PsCreateSystemThread", "ZwClose",
            "PsTerminateSystemThread",
        ]
        # 0x000 name, 0x060 Us, 0x080 Dev, 0x090 Mode, 0x0A0 ThrH, 0x0A8 ObservedMj
        data = bytearray(0x200)
        _put_wstr(data, 0x000, r"\Device\SyncCallTest")

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            for r in (RBX, R12, R13, R14, R15):
                a.push_reg(r)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RCX)
            a.lea_reg_label(RAX, "dispatch_fn")
            _st64(a, R12, 0x70 + 0x0E * 8, RAX)

            _init_us(a, iat, 0x3060, 0x3000)
            _create_dev(a, iat, R12, 0x3060, 0x3080)
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3080)
            a.mov_reg_reg(R13, RAX)

            def _run_case(mode: int, step_base: int) -> None:
                a.mov_reg_imm64(RCX, 2)
                a.xor_reg_reg(RDX)
                a.call_iat(iat["IoAllocateIrp"])
                a.fail_if_zero(step_base, "epilog")
                a.mov_reg_reg(R14, RAX)
                _ld64(a, RBX, R14, 0xB8)
                a.emit(b"\x48\x83\xEB\x48")  # NextSp = CurSp - 0x48
                _st8i(a, RBX, 0x00, 0x0E)
                a.mov_reg_imm64(RAX, mode)
                _st_rva32(a, 0x3090)
                a.mov_reg_reg(RCX, R13)
                a.mov_reg_reg(RDX, R14)
                a.call_iat(iat["IoSynchronousCallDriver"])

            # A: sync success + MajorFunction preserved
            _run_case(0, 2)
            _eq32(a, 0, 3, "epilog")
            _ld_rva32(a, 0x30A8)
            _eq32(a, 0x0E, 4, "epilog")

            # B: sync error
            _run_case(1, 5)
            _eq32(a, 0xC0000010, 6, "epilog")

            # C: async STATUS_PENDING completed by worker thread
            _run_case(2, 7)
            _eq32(a, 0, 8, "epilog")
            _ld64(a, RAX, R14, 0x38)
            _eq64(a, 0xBEEF, 9, "epilog")
            a.mov_rax_rva64(0x30A0)
            a.test_rax_rax()
            a.jz("skip_close")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])
            a.label("skip_close")

            # D: CurrentLocation <= 1 -> 0xC000000D
            _st8i(a, R14, 0x43, 1)
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_reg(RDX, R14)
            a.call_iat(iat["IoSynchronousCallDriver"])
            _eq32(a, 0xC000000D, 10, "epilog")

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["IoFreeIrp"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoDeleteDevice"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x40)
            for r in (R15, R14, R13, R12, RBX):
                a.pop_reg(r)
            a.ret()

            a.label("dispatch_fn")
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_reg_reg(RBX, RDX)
            _ld64(a, RAX, RBX, 0xB8)
            a.emit(b"\x0F\xB6\x00")
            _st_rva32(a, 0x30A8)
            _ld_rva32(a, 0x3090)
            a.cmp_eax_imm32(0)
            a.jz("disp_ok")
            a.cmp_eax_imm32(1)
            a.jz("disp_err")
            a.lea_reg_rva(RCX, 0x30A0)
            a.mov_reg_imm64(RDX, 0x001FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _zero_stk(a, (0x20,))
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RBX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.mov_reg_imm64(RAX, 0x00000103)
            a.jmp_label("disp_done")

            a.label("disp_ok")
            _st32i(a, RBX, 0x30, 0)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RAX)
            a.jmp_label("disp_done")

            a.label("disp_err")
            _st32i(a, RBX, 0x30, 0xC0000010)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.mov_reg_imm64(RAX, 0xC0000010)

            a.label("disp_done")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker_fn")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            _st32i(a, RBX, 0x30, 0)
            a.mov_reg_imm64(RAX, 0xBEEF)
            _st64(a, RBX, 0x38, RAX)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        self._exec("sync_call.sys", imports, build, data)

    def test_io_create_file_and_hint(self) -> None:
        imports = [
            "RtlInitUnicodeString", "IoCreateDevice", "IoDeleteDevice",
            "IoCreateFile", "IoCreateFileSpecifyDeviceObjectHint", "ZwClose",
        ]
        data = bytearray(0x240)
        _put_wstr(data, 0x000, r"\Device\CreateFileTest")
        _put_wstr(data, 0x0E0, r"\??\C:\kevlar_synth_test.bin")

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            for r in (RBX, R12, R13):
                a.push_reg(r)
            a.sub_rsp(0x80)
            a.mov_reg_reg(R12, RCX)

            _init_us(a, iat, 0x3060, 0x3000)
            _create_dev(a, iat, R12, 0x3060, 0x30C8)
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x30C8)
            a.mov_reg_reg(R13, RAX)

            def _init_oa(oa_rva: int, us_rva: int) -> None:
                a.lea_reg_rva(RBX, oa_rva)
                _st32i(a, RBX, 0x00, 0x30)
                a.lea_reg_rva(RAX, us_rva)
                _st64(a, RBX, 0x10, RAX)
                _st32i(a, RBX, 0x18, 0x240)

            _init_oa(0x3080, 0x3060)
            _call_create_file(a, iat["IoCreateFile"], 0x30C0, 0x3080, 0x30B0, disp=1)
            a.fail_if_nonzero_eax(2, "epilog")
            a.mov_rax_rva64(0x30C0)
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            _call_create_file(a, iat["IoCreateFileSpecifyDeviceObjectHint"], 0x30C0, 0x3080, 0x30B0, disp=1, hint_reg=R13)
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x30C0)
            a.fail_if_zero(5, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            _init_us(a, iat, 0x3160, 0x30E0)
            _init_oa(0x3180, 0x3160)
            _call_create_file(a, iat["IoCreateFile"], 0x30C0, 0x3180, 0x30B0, disp=5)
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x30C0)
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            _call_create_file(a, iat["IoCreateFile"], 0x30C0, 0x3080, 0x30B0, disp=1, file_type=3)
            _eq32(a, 0xC000000D, 8, "epilog")
            _call_create_file(a, iat["IoCreateFileSpecifyDeviceObjectHint"], 0x30C0, 0x3080, 0x30B0, disp=1, file_type=3, hint_reg=R13)
            _eq32(a, 0xC000000D, 9, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoDeleteDevice"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x80)
            for r in (R13, R12, RBX):
                a.pop_reg(r)
            a.ret()
            return 0x1000

        self._exec("io_create_file.sys", imports, build, data)

    def test_stack_limits_and_activity_ids(self) -> None:
        imports = [
            "IoGetStackLimits", "IoGetRemainingStackSize", "IoAllocateActivityId",
            "IoSetActivityIdIrp", "IoGetActivityIdIrp",
            "IoSetActivityIdThread", "IoGetActivityIdThread",
        ]
        data = bytearray(0x100)
        struct.pack_into("<QQ", data, 0x020, 0x1122334455667788, 0x99AABBCCDDEEFF00)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            for r in (R12, R13, R14, R15):
                a.push_reg(r)
            a.sub_rsp(0x28)

            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3008)
            a.call_iat(iat["IoGetStackLimits"])
            _ld_gs64(a, 0x10)
            a.mov_reg_reg(R12, RAX)
            a.mov_rax_rva64(0x3000)
            _eq_reg(a, R12, 1, "epilog")
            _ld_gs64(a, 0x08)
            a.mov_reg_reg(R13, RAX)
            a.mov_rax_rva64(0x3008)
            _eq_reg(a, R13, 2, "epilog")

            a.call_iat(iat["IoGetRemainingStackSize"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R14, R13)
            a.emit(b"\x4D\x29\xE6")  # sub r14, r12
            a.cmp_rax_reg(R14)
            a.jae("bad_rem")
            a.jmp_label("ok_rem")
            a.label("bad_rem")
            a.mov_reg_imm64(RAX, 0xC0000F04)
            a.jmp_label("epilog")
            a.label("ok_rem")

            a.lea_reg_rva(RCX, 0x3010)
            a.call_iat(iat["IoAllocateActivityId"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.mov_rax_rva64(0x3010)
            a.emit(b"\x48\x0B\x05" + struct.pack("<i", 0x3018 - (a.rva + 7)))
            a.fail_if_zero(6, "epilog")

            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoGetActivityIdIrp"])
            _eq32(a, 0xC0000225, 7, "epilog")

            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["IoSetActivityIdIrp"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoGetActivityIdIrp"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_rax_rva64(0x3030)
            a.mov_reg_reg(R15, RAX)
            a.mov_rax_rva64(0x3010)
            _eq_reg(a, R15, 10, "epilog")

            a.call_iat(iat["IoGetActivityIdThread"])
            _eq64(a, 0, 11, "epilog")
            a.lea_reg_rva(RCX, 0x3020)
            a.call_iat(iat["IoSetActivityIdThread"])
            _eq64(a, 0, 12, "epilog")
            a.call_iat(iat["IoGetActivityIdThread"])
            a.lea_reg_rva(R15, 0x3020)
            _eq_reg(a, R15, 13, "epilog")

            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoSetActivityIdIrp"])
            a.fail_if_nonzero_eax(14, "epilog")
            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoGetActivityIdIrp"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x3030)
            _eq64(a, 0x1122334455667788, 16, "epilog")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["IoSetActivityIdThread"])
            a.lea_reg_rva(R15, 0x3020)
            _eq_reg(a, R15, 17, "epilog")

            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoSetActivityIdIrp"])
            a.fail_if_nonzero_eax(18, "epilog")
            a.lea_reg_rva(RCX, 0x3040)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoGetActivityIdIrp"])
            _eq32(a, 0xC0000225, 19, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            for r in (R15, R14, R13, R12):
                a.pop_reg(r)
            a.ret()
            return 0x1000

        self._exec("stack_act.sys", imports, build, data)

    def test_device_interface_property_data(self) -> None:
        imports = ["RtlInitUnicodeString", "IoSetDeviceInterfacePropertyData", "IoGetDeviceInterfacePropertyData"]
        data = bytearray(0x200)
        _put_wstr(data, 0x000, "\\DosDevices\\KevlarPropIfc\\")
        _put_wstr(data, 0x060, "\\??\\kevlarpropifc")
        _put_wstr(data, 0x0C0, "\\\\?\\KEVLARPROPIFC\\")
        struct.pack_into("<IHH8BI", data, 0x160, 0xA45C254E, 0xDF1C, 0x4EFD, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0, 14)
        struct.pack_into("<I", data, 0x180, 0x11223344)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.sub_rsp(0x58)
            for us, s in ((0x3120, 0x3000), (0x3130, 0x3060), (0x3140, 0x30C0)):
                _init_us(a, iat, us, s)

            _call_set_prop(a, iat["IoSetDeviceInterfacePropertyData"], 0x3120, 0x3160, 0, 7, 4, 0x3180)
            a.fail_if_nonzero_eax(1, "epilog")

            _call_get_prop(a, iat["IoGetDeviceInterfacePropertyData"], 0x3130, 0x3160, 0, 0, None, 0x3188, 0x318C)
            _eq32(a, 0xC0000023, 2, "epilog")
            _ld_rva32(a, 0x3188)
            _eq32(a, 4, 3, "epilog")
            _ld_rva32(a, 0x318C)
            _eq32(a, 7, 4, "epilog")

            _call_get_prop(a, iat["IoGetDeviceInterfacePropertyData"], 0x3140, 0x3160, 0, 4, 0x3184, 0x3188, 0x318C)
            a.fail_if_nonzero_eax(5, "epilog")
            _ld_rva32(a, 0x3184)
            _eq32(a, 0x11223344, 6, "epilog")

            _call_set_prop(a, iat["IoSetDeviceInterfacePropertyData"], 0x3130, 0x3160, 0, 7, 0, None)
            a.fail_if_nonzero_eax(7, "epilog")

            _call_get_prop(a, iat["IoGetDeviceInterfacePropertyData"], 0x3120, 0x3160, 0, 4, 0x3184, 0x3188, 0x318C)
            _eq32(a, 0xC0000225, 8, "epilog")
            _ld_rva32(a, 0x3188)
            _eq32(a, 0, 9, "epilog")
            _ld_rva32(a, 0x318C)
            _eq32(a, 0, 10, "epilog")

            _call_set_prop(a, iat["IoSetDeviceInterfacePropertyData"], 0x3120, 0x3160, 1, 7, 0, None)
            _eq32(a, 0xC000000D, 11, "epilog")
            _call_get_prop(a, iat["IoGetDeviceInterfacePropertyData"], 0x3120, 0x3160, 1, 0, None, 0x3188, 0x318C)
            _eq32(a, 0xC000000D, 12, "epilog")
            _call_set_prop(a, iat["IoSetDeviceInterfacePropertyData"], 0x3120, 0x3160, 0, 7, 4, None)
            _eq32(a, 0xC000000D, 13, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.ret()
            return 0x1000

        self._exec("ifc_props.sys", imports, build, data)

    def test_misc_wdm_ob_ps_ke_helpers(self) -> None:
        imports = [
            "RtlInitUnicodeString", "IoCreateDevice", "IoDeleteDevice",
            "IoInvalidateDeviceRelations", "IoInvalidateDeviceState",
            "IoCreateSymbolicLink2", "ObfReferenceObjectWithTag",
            "ObfDereferenceObjectWithTag", "KeGetCurrentThread",
            "PsIsThreadTerminating", "KeSetActualBasePriorityThread",
            "KeQueryHighestNodeNumber", "KeQueryNodeActiveAffinity",
            "KeQueryDpcWatchdogInformation", "KeGetRecommendedSharedDataAlignment",
        ]
        data = bytearray(0x400)
        _put_wstr(data, 0x000, r"\Device\MiscWdmDev")
        _put_wstr(data, 0x050, r"\DosDevices\MiscWdmLink")
        data[0x110:0x124] = b"\xAA" * 20
        data[0x140 + 0x233] = 8

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            for r in (RBX, R12, R13):
                a.push_reg(r)
            a.sub_rsp(0x40)
            a.mov_reg_reg(R12, RCX)

            _init_us(a, iat, 0x30B0, 0x3000)
            _init_us(a, iat, 0x30C0, 0x3050)
            _create_dev(a, iat, R12, 0x30B0, 0x30D0)
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x30D0)
            a.mov_reg_reg(R13, RAX)

            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IoInvalidateDeviceRelations"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoInvalidateDeviceState"])

            a.lea_reg_rva(RCX, 0x30C0)
            a.lea_reg_rva(RDX, 0x30B0)
            a.call_iat(iat["IoCreateSymbolicLink2"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x67615454)
            a.call_iat(iat["ObfReferenceObjectWithTag"])
            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x67615454)
            a.call_iat(iat["ObfDereferenceObjectWithTag"])

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PsIsThreadTerminating"])
            a.emit(b"\x0F\xB6\xC0")
            _eq32(a, 0, 3, "epilog")

            a.lea_reg_rva(RBX, 0x3140)
            _st8i(a, RBX, 0x184, 4)
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PsIsThreadTerminating"])
            a.emit(b"\x0F\xB6\xC0")
            _eq32(a, 1, 4, "epilog")

            _st8i(a, RBX, 0x184, 0)
            _st32i(a, RBX, 0x78, 0x8000)
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PsIsThreadTerminating"])
            a.emit(b"\x0F\xB6\xC0")
            _eq32(a, 1, 5, "epilog")

            for new_p, exp_old, step in ((12, 8, 6), (99, 12, 7), (0xFFFFFFFFFFFFFFFB, 31, 8)):
                a.mov_reg_reg(RCX, RBX)
                a.mov_reg_imm64(RDX, new_p)
                a.call_iat(iat["KeSetActualBasePriorityThread"])
                _eq32(a, exp_old, step, "epilog")
            a.emit(b"\x0F\xBE\x83" + struct.pack("<i", 0x233))
            _eq32(a, 0, 9, "epilog")

            a.call_iat(iat["KeQueryHighestNodeNumber"])
            a.emit(b"\x0F\xB7\xC0")
            _eq32(a, 0, 10, "epilog")

            a.xor_reg_reg(RCX)
            a.lea_reg_rva(RDX, 0x30E0)
            a.lea_reg_rva(R8, 0x3100)
            a.call_iat(iat["KeQueryNodeActiveAffinity"])
            a.mov_rax_rva64(0x30E0)
            a.fail_if_zero(11, "epilog")
            a.emit(b"\x0F\xB7\x05" + struct.pack("<i", 0x3100 - (a.rva + 7)))
            a.fail_if_zero(12, "epilog")

            a.mov_reg_imm64(RCX, 1)
            a.lea_reg_rva(RDX, 0x30F0)
            a.lea_reg_rva(R8, 0x3102)
            a.call_iat(iat["KeQueryNodeActiveAffinity"])
            a.mov_rax_rva64(0x30F0)
            _eq64(a, 0, 13, "epilog")
            a.emit(b"\x0F\xB7\x05" + struct.pack("<i", 0x3102 - (a.rva + 7)))
            _eq32(a, 0, 14, "epilog")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryDpcWatchdogInformation"])
            _eq32(a, 0xC000000D, 15, "epilog")
            a.lea_reg_rva(RCX, 0x3110)
            a.call_iat(iat["KeQueryDpcWatchdogInformation"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(0x3110)
            _eq64(a, 0, 17, "epilog")
            a.mov_rax_rva64(0x3118)
            _eq64(a, 0, 18, "epilog")
            _ld_rva32(a, 0x3120)
            _eq32(a, 0, 19, "epilog")

            a.call_iat(iat["KeGetRecommendedSharedDataAlignment"])
            _eq32(a, 64, 20, "epilog")

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoDeleteDevice"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x40)
            for r in (R13, R12, RBX):
                a.pop_reg(r)
            a.ret()
            return 0x1000

        self._exec("misc_wdm.sys", imports, build, data)


if __name__ == "__main__":
    unittest.main()
