#!/usr/bin/env python3
"""Synthetic PE64 regression tests for sync primitives, PsLoadedModuleList sentinel, time/codepage/FSCTL/sysinfo/static exports/ProbeFor*."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )
    from .test_kevlar_isa_paging_and_sync_fixes import _build_seh_driver, _emit_memcmp32_fail, _put_wstr
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX, RBX, RCX, RDX, R8, R9, R10, R11, R12,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )
    from test_kevlar_isa_paging_and_sync_fixes import (  # type: ignore[no-redef]
        _build_seh_driver, _emit_memcmp32_fail, _put_wstr,
    )


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSyncAbiQueryFixes(KevlarTestBase):
    def _run_ok(self, sys_bytes: bytes, extra_args: list[str] | None = None, name: str = "t.sys") -> dict:
        with tempfile.TemporaryDirectory(prefix="kevlar_iter3b_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=extra_args, driver_name=name)
            raw_st = summary.get("driver_entry_status")
            st_int = int(raw_st, 16) if isinstance(raw_st, str) else int(raw_st or -1)
            self.assertEqual(
                st_int, 0,
                f"{name} failed: status={raw_st!r} "
                f"stop={summary.get('stop_reason')}\nSTDOUT:\n{cp.stdout[-3000:]}\nSTDERR:\n{cp.stderr[-1000:]}",
            )
            return summary

    def test_08_ex_spinlock_shared_and_pushlock_no_steal(self) -> None:
        imports = [
            "ExInitializePushLock", "ExfAcquirePushLockExclusive", "ExfReleasePushLockExclusive",
            "ExfAcquirePushLockShared", "ExfReleasePushLockShared",
            "ExAcquireSpinLockShared", "ExReleaseSpinLockShared",
            "PsCreateSystemThread", "PsTerminateSystemThread", "KeWaitForSingleObject",
            "ObReferenceObjectByHandle", "ObfDereferenceObject", "ZwClose",
        ]
        data = bytearray(0x200)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExInitializePushLock"])
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfAcquirePushLockShared"])
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfAcquirePushLockShared"])
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RCX, 0x21)
            a.cmp_rax_reg(RCX)
            a.jz("sh2_ok")
            a.mov_reg_imm64(RAX, 0xC0000801)
            a.jmp_label("epilog")
            a.label("sh2_ok")
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfReleasePushLockShared"])
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RCX, 0x11)
            a.cmp_rax_reg(RCX)
            a.jz("sh1_ok")
            a.mov_reg_imm64(RAX, 0xC0000802)
            a.jmp_label("epilog")
            a.label("sh1_ok")
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfReleasePushLockShared"])

            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfAcquirePushLockExclusive"])
            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R8)
            a.lea_reg_label(R10, "worker")
            a.mov_rsp_off_reg(0x28, R10)
            a.mov_rsp_off_reg(0x30, R8)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_reg_imm64(RCX, 50000)
            a.label("spin")
            a.emit(b"\x48\xFF\xC9")
            a.jnz("spin")
            a.lea_reg_rva(RCX, 0x3010)
            a.emit(b"\x48\x8B\x01")
            a.test_rax_rax()
            a.jz("no_steal_ok")
            a.mov_reg_imm64(RAX, 0xC0000803)
            a.jmp_label("epilog")
            a.label("no_steal_ok")
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfReleasePushLockExclusive"])
            a.lea_reg_rva(RCX, 0x3040)
            a.emit(b"\x48\x8B\x09")
            a.mov_reg_imm64(RDX, 0x100000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(R10, 0x3050)
            a.mov_rsp_off_reg(0x20, R10)
            a.mov_rsp_off_reg(0x28, R8)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.lea_reg_rva(RCX, 0x3050)
            a.emit(b"\x48\x8B\x09")
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R8)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.lea_reg_rva(RCX, 0x3010)
            a.emit(b"\x48\x8B\x01")
            a.mov_reg_imm64(RCX, 1)
            a.cmp_rax_reg(RCX)
            a.jz("worker_ran_ok")
            a.mov_reg_imm64(RAX, 0xC0000804)
            a.jmp_label("epilog")
            a.label("worker_ran_ok")
            a.lea_reg_rva(RCX, 0x3018)
            a.call_iat(iat["ExAcquireSpinLockShared"])
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(RCX, 0x3018)
            a.call_iat(iat["ExReleaseSpinLockShared"])
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()

            a.label("worker")
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfAcquirePushLockExclusive"])
            a.lea_reg_rva(RCX, 0x3010)
            a.mov_reg_imm64(RAX, 1)
            a.emit(b"\x48\x89\x01")
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["ExfReleasePushLockExclusive"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(data)), name="t08_sync.sys")

    def test_09_psloadedmodulelist_real_sentinel_walk(self) -> None:
        imports = ["PsLoadedModuleList"]

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.mov_rax_rva64(iat["PsLoadedModuleList"])
            a.mov_reg_reg(R12, RAX)
            a.xor_reg_reg(R8)
            a.emit(b"\x48\x8B\x18")
            a.label("fwd")
            a.emit(b"\x4C\x39\xE3")
            a.jz("fwd_done")
            a.emit(b"\x49\xFF\xC0")
            a.emit(b"\x49\x81\xF8\x00\x02\x00\x00")
            a.ja("fail_loop")
            a.emit(b"\x48\x8B\x43\x30")
            a.test_rax_rax()
            a.jz("fail_null")
            a.emit(b"\x48\x8B\x1B")
            a.jmp_label("fwd")
            a.label("fwd_done")
            a.emit(b"\x49\x83\xF8\x02")
            a.jb("fail_few")
            a.xor_reg_reg(R9)
            a.emit(b"\x49\x8B\x5C\x24\x08")
            a.label("bwd")
            a.emit(b"\x4C\x39\xE3")
            a.jz("bwd_done")
            a.emit(b"\x49\xFF\xC1")
            a.emit(b"\x49\x81\xF9\x00\x02\x00\x00")
            a.ja("fail_loop")
            a.emit(b"\x48\x8B\x5B\x08")
            a.jmp_label("bwd")
            a.label("bwd_done")
            a.emit(b"\x4D\x39\xC8")
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000904)
            a.ret()
            a.label("fail_loop")
            a.mov_reg_imm64(RAX, 0xC0000901)
            a.ret()
            a.label("fail_null")
            a.mov_reg_imm64(RAX, 0xC0000902)
            a.ret()
            a.label("fail_few")
            a.mov_reg_imm64(RAX, 0xC0000903)
            a.ret()
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build), name="t09_psmodlist.sys")

    def test_10_ke_query_interrupt_time_precise(self) -> None:
        imports = ["KeQueryInterruptTimePrecise"]

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3000)
            a.call_iat(iat["KeQueryInterruptTimePrecise"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x4C\x8B\x29")
            a.emit(b"\x4D\x85\xED")
            a.jnz("q1_ok")
            a.mov_reg_imm64(RAX, 0xC0000A01)
            a.jmp_label("epilog")
            a.label("q1_ok")
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeQueryInterruptTimePrecise"])
            a.emit(b"\x4C\x39\xE0")
            a.jae("mono_ok")
            a.mov_reg_imm64(RAX, 0xC0000A02)
            a.jmp_label("epilog")
            a.label("mono_ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(0x100)), name="t10_irqtime.sys")

    def test_11_rtl_codepage_1252_437_and_upcase_oem(self) -> None:
        imports = [
            "RtlAnsiStringToUnicodeString", "RtlUnicodeStringToAnsiString",
            "RtlUnicodeStringToOemString", "RtlUpcaseUnicodeStringToOemString",
            "RtlFreeUnicodeString", "RtlFreeAnsiString", "RtlFreeOemString",
        ]
        data = bytearray(0x400)
        data[0x000:0x005] = b"ab\xE9z\x00"
        struct.pack_into("<HHIQ", data, 0x010, 4, 5, 0, 0xFFFFF80100003000)
        u_bytes = "ab\u00e9z".encode("utf-16le")
        data[0x040 : 0x040 + len(u_bytes)] = u_bytes
        struct.pack_into("<HHIQ", data, 0x060, len(u_bytes), len(u_bytes) + 2, 0, 0xFFFFF80100003040)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3010)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlAnsiStringToUnicodeString"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x48\x8B\x41\x08")
            a.emit(b"\x0F\xB7\x40\x04")  # movzx eax, word ptr [rax+4]
            a.cmp_eax_imm32(0x00E9)
            a.jz("a2u_ok")
            a.mov_reg_imm64(RAX, 0xC0000B01)
            a.jmp_label("epilog")
            a.label("a2u_ok")
            a.lea_reg_rva(RCX, 0x3120)
            a.lea_reg_rva(RDX, 0x3060)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlUnicodeStringToOemString"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RCX, 0x3120)
            a.emit(b"\x48\x8B\x41\x08")
            a.emit(b"\x0F\xB6\x40\x02")
            a.cmp_eax_imm32(0x82)
            a.jz("u2o_ok")
            a.mov_reg_imm64(RAX, 0xC0000B02)
            a.jmp_label("epilog")
            a.label("u2o_ok")
            a.lea_reg_rva(RCX, 0x3140)
            a.lea_reg_rva(RDX, 0x3060)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["RtlUpcaseUnicodeStringToOemString"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.lea_reg_rva(RCX, 0x3140)
            a.emit(b"\x48\x8B\x41\x08")
            a.emit(b"\x8B\x00")
            a.cmp_eax_imm32(struct.unpack("<I", b"AB\x90Z")[0])
            a.jz("up_ok")
            a.mov_reg_imm64(RAX, 0xC0000B03)
            a.jmp_label("epilog")
            a.label("up_ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(data)), name="t11_codepage.sys")

    def test_12_zw_fs_control_file_dispatches_mj_fsctl(self) -> None:
        imports = [
            "RtlInitUnicodeString", "IoCreateDevice", "IoCreateSymbolicLink",
            "ZwCreateFile", "ZwFsControlFile", "ZwDeviceIoControlFile",
            "ZwClose", "IofCompleteRequest",
        ]
        data = bytearray(0x400)
        _put_wstr(data, 0x000, "\\Device\\KevlarFsctlTest")
        _put_wstr(data, 0x060, "\\DosDevices\\KevlarFsctlTest")

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x60)
            a.mov_reg_reg(RBX, RCX)
            a.lea_reg_label(RAX, "disp_create")
            a.emit(b"\x48\x89\x43\x70")
            a.lea_reg_label(RAX, "disp_fsctl")
            a.emit(b"\x48\x89\x83\xD8\x00\x00\x00")
            a.lea_reg_label(RAX, "disp_ioctl")
            a.emit(b"\x48\x89\x83\xE0\x00\x00\x00")

            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3100)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(R10)
            a.mov_rsp_off_reg(0x20, R10)
            a.mov_rsp_off_reg(0x28, R10)
            a.lea_reg_rva(R10, 0x3120)
            a.mov_rsp_off_reg(0x30, R10)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_rva(RCX, 0x3140)
            a.emit(b"\xC7\x01\x30\x00\x00\x00")
            a.lea_reg_rva(RDX, 0x3100)
            a.emit(b"\x48\x89\x51\x10")
            a.emit(b"\xC7\x41\x18\x40\x00\x00\x00")
            a.lea_reg_rva(RCX, 0x3180)
            a.mov_reg_imm64(RDX, 0xC0000000)
            a.lea_reg_rva(R8, 0x3140)
            a.lea_reg_rva(R9, 0x3190)
            a.xor_reg_reg(R10)
            a.mov_rsp_off_reg(0x20, R10)
            a.mov_rsp_off_reg(0x28, R10)
            a.mov_reg_imm64(R11, 3)
            a.mov_rsp_off_reg(0x30, R11)
            a.mov_reg_imm64(R11, 1)
            a.mov_rsp_off_reg(0x38, R11)
            a.mov_rsp_off_reg(0x40, R10)
            a.mov_rsp_off_reg(0x48, R10)
            a.mov_rsp_off_reg(0x50, R10)
            a.call_iat(iat["ZwCreateFile"])
            a.fail_if_nonzero_eax(2, "epilog")

            for fn, ctl, exp_st, err_code in (
                ("ZwFsControlFile", 0x00090000, 0x1234000D, 0xC0000C01),
                ("ZwDeviceIoControlFile", 0x00220000, 0x1234000E, 0xC0000C02),
            ):
                a.lea_reg_rva(RCX, 0x3180)
                a.emit(b"\x48\x8B\x09")
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.lea_reg_rva(R10, 0x31A0)
                a.mov_rsp_off_reg(0x20, R10)
                a.mov_reg_imm64(R10, ctl)
                a.mov_rsp_off_reg(0x28, R10)
                a.xor_reg_reg(R10)
                a.mov_rsp_off_reg(0x30, R10)
                a.mov_rsp_off_reg(0x38, R10)
                a.mov_rsp_off_reg(0x40, R10)
                a.mov_rsp_off_reg(0x48, R10)
                a.call_iat(iat[fn])
                ok_lbl = f"ctl_ok_{fn}"
                a.cmp_eax_imm32(exp_st)
                a.jz(ok_lbl)
                a.mov_reg_imm64(RAX, err_code)
                a.jmp_label("epilog")
                a.label(ok_lbl)

            a.lea_reg_rva(RCX, 0x3180)
            a.emit(b"\x48\x8B\x09")
            a.call_iat(iat["ZwClose"])
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(RBX)
            a.ret()

            for lbl, ret_val in (("disp_create", 0), ("disp_fsctl", 0x1234000D), ("disp_ioctl", 0x1234000E)):
                a.label(lbl)
                a.sub_rsp(0x28)
                a.mov_reg_imm64(RAX, ret_val)
                a.emit(b"\x89\x42\x30")
                a.mov_reg_reg(RCX, RDX)
                a.xor_reg_reg(RDX)
                a.call_iat(iat["IofCompleteRequest"])
                a.mov_reg_imm64(RAX, ret_val)
                a.add_rsp(0x28)
                a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(data)), name="t12_fsctl.sys")

    def test_13_sysinfo_codeintegrity_and_secureboot_exact_sizes(self) -> None:
        imports = ["ZwQuerySystemInformation"]
        data = bytearray(0x200)
        data[0x000:0x020] = b"\xCC" * 32
        data[0x020:0x040] = b"\xCC" * 32
        data[0x040:0x048] = struct.pack("<II", 8, 0x00000401)
        data[0x048:0x060] = b"\xCC" * 24
        data[0x060:0x062] = b"\x01\x01"
        data[0x062:0x080] = b"\xCC" * 30

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            for cls, buf_off, exp_off, exp_len, err1, err2 in (
                (0x67, 0x3000, 0x3040, 8, 0xC0000D01, 0xC0000D02),
                (0x91, 0x3020, 0x3060, 2, 0xC0000D03, 0xC0000D04),
            ):
                a.mov_reg_imm64(RCX, cls)
                a.lea_reg_rva(RDX, buf_off)
                a.mov_reg_imm64(R8, 32)
                a.lea_reg_rva(R9, 0x3100)
                a.call_iat(iat["ZwQuerySystemInformation"])
                a.fail_if_nonzero_eax(cls, "epilog")
                a.lea_reg_rva(RCX, 0x3100)
                a.emit(b"\x8B\x01")
                a.cmp_eax_imm32(exp_len)
                ok_lbl = f"rl_{cls}_ok"
                a.jz(ok_lbl)
                a.mov_reg_imm64(RAX, err1)
                a.jmp_label("epilog")
                a.label(ok_lbl)
                _emit_memcmp32_fail(a, buf_off, exp_off, err2, "epilog")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        self._run_ok(build_synthetic_sys(imports, build, bytes(data)), name="t13_sysinfo.sys")

    def test_14_static_exports_probe_and_iothreadtoprocess(self) -> None:
        imports = [
            "__C_specific_handler", "KiBugCheckData", "SeExports",
            "IoAdapterObjectType", "MmBadPointer", "FsRtlLegalAnsiCharacterArray",
            "ZwAllocateVirtualMemory", "ProbeForRead", "ProbeForWrite",
            "KeGetCurrentThread", "IoThreadToProcess", "IoGetCurrentProcess",
        ]
        data = bytearray(0x200)
        struct.pack_into("<Q", data, 0x010, 0x1000)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_rax_rva64(iat["MmBadPointer"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xFFFFFFFF00000000)
            a.cmp_rax_reg(RCX)
            a.jz("badptr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("badptr_ok")
            a.mov_rax_rva64(iat["IoAdapterObjectType"])
            a.emit(b"\x48\x8B\x00")
            a.fail_if_zero(2, "epilog")
            a.mov_rax_rva64(iat["FsRtlLegalAnsiCharacterArray"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x0F\xB6\x40\x2A")  # movzx eax, byte ptr [rax+0x2A] ('*')
            a.emit(b"\xA8\x08")
            a.jnz("fsrtl_ok1")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("fsrtl_ok1")
            a.mov_rax_rva64(iat["FsRtlLegalAnsiCharacterArray"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x0F\xB6\x40\x2F")  # movzx eax, byte ptr [rax+0x2F] ('/')
            a.test_al_al()
            a.jz("fsrtl_ok2")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("fsrtl_ok2")
            a.mov_rax_rva64(iat["SeExports"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x48\x8B\x80\xC0\x00\x00\x00")  # mov rax, [rax+0xC0] (SeWorldSid)
            a.emit(b"\x0F\xB6\x40\x07")  # movzx eax, byte ptr [rax+7] (Authority == 1)
            a.cmp_eax_imm32(1)
            a.jz("world_ok")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("world_ok")
            a.mov_rax_rva64(iat["SeExports"])
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x48\x8B\x80\x18\x01\x00\x00")  # mov rax, [rax+0x118] (SeAliasUsersSid)
            a.emit(b"\x8B\x40\x0C")
            a.cmp_eax_imm32(545)
            a.jz("users_ok")
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label("users_ok")
            a.mov_rax_rva64(iat["KiBugCheckData"])
            a.mov_reg_imm64(RCX, 0x1122334455667788)
            a.emit(b"\x48\x89\x48\x20")
            a.emit(b"\x48\x8B\x50\x20")
            a.emit(b"\x48\x39\xCA")
            a.jz("bcd_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("bcd_ok")
            a.mov_reg_imm64(RCX, ~0)
            a.lea_reg_rva(RDX, 0x3000)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3010)
            a.mov_reg_imm64(R10, 0x3000)
            a.mov_rsp_off_reg(0x20, R10)
            a.mov_reg_imm64(R10, 0x02)
            a.mov_rsp_off_reg(0x28, R10)
            a.call_iat(iat["ZwAllocateVirtualMemory"])
            a.fail_if_nonzero_eax(8, "epilog")
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\x48\x8B\x19")
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["ProbeForRead"])
            a.label("try_w")
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 16)
            a.mov_reg_imm64(R8, 1)
            a.call_iat(iat["ProbeForWrite"])
            a.label("try_w_end")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("w_fault_ok")
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoThreadToProcess"])
            a.mov_reg_reg(RBX, RAX)
            a.call_iat(iat["IoGetCurrentProcess"])
            a.cmp_rax_reg(RBX)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")
            return 0x1000

        self._run_ok(
            _build_seh_driver(imports, build, data_blob=bytes(data), scope_specs=[("try_w", "try_w_end", "w_fault_ok")]),
            name="t14_exports_probe.sys",
        )


if __name__ == "__main__":
    unittest.main()
