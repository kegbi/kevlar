#!/usr/bin/env python3
"""Synthetic PE64 .sys tests for rundown protection, pushlocks, _KQUEUE, lists, work items, and RtlRunOnce."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, Asm64, KevlarTestBase, build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, Asm64, KevlarTestBase, build_synthetic_sys,
    )


def _mov_rax_reg_mem(a: Asm64, reg: int, disp: int = 0) -> None:
    rex = 0x48 | (0x01 if reg >= 8 else 0)
    a.emit(bytes([rex, 0x8B, 0x80 | (reg & 7)]) + struct.pack("<i", disp))


def _mov_rva32_imm(a: Asm64, rva: int, val: int) -> None:
    a.emit(b"\xC7\x05" + struct.pack("<iI", rva - (a.rva + 10), val & 0xFFFFFFFF))


def _inc_rva32(a: Asm64, rva: int) -> None:
    a.emit(b"\xFF\x05" + struct.pack("<i", rva - (a.rva + 6)))


def _cmp_rva32(a: Asm64, rva: int, val: int) -> None:
    a.emit(b"\x81\x3D" + struct.pack("<iI", rva - (a.rva + 10), val & 0xFFFFFFFF))


def _cmp_rva64_imm32(a: Asm64, rva: int, val: int) -> None:
    a.emit(b"\x48\x81\x3D" + struct.pack("<iI", rva - (a.rva + 11), val & 0xFFFFFFFF))


def _mov_rva64_reg(a: Asm64, rva: int, reg: int) -> None:
    rex = 0x48 | (0x04 if reg >= 8 else 0)
    a.emit(bytes([rex, 0x89, ((reg & 7) << 3) | 0x05]) + struct.pack("<i", rva - (a.rva + 7)))


def _store_ptr_val(a: Asm64, ptr_reg: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.emit(bytes([0x49 if ptr_reg >= 8 else 0x48, 0x89, ptr_reg & 7]))


def _check_al(a: Asm64, expect_nz: bool, err: int, epilog: str) -> None:
    ok = f"_al_{err}_{len(a.buf)}"
    a.test_al_al()
    (a.jnz if expect_nz else a.jz)(ok)
    a.mov_reg_imm64(RAX, err)
    a.jmp_label(epilog)
    a.label(ok)


def _check_eax(a: Asm64, expect: int, err: int, epilog: str) -> None:
    ok = f"_ex_{err}_{len(a.buf)}"
    a.cmp_eax_imm32(expect)
    a.jz(ok)
    a.mov_reg_imm64(RAX, err)
    a.jmp_label(epilog)
    a.label(ok)


def _check_rax_rva(a: Asm64, target_rva: int, err: int, epilog: str) -> None:
    ok = f"_rr_{err}_{len(a.buf)}"
    a.lea_reg_rva(RBX, target_rva)
    a.cmp_rax_reg(RBX)
    a.jz(ok)
    a.mov_reg_imm64(RAX, err)
    a.jmp_label(epilog)
    a.label(ok)


def _check_rax_zero(a: Asm64, err: int, epilog: str) -> None:
    ok = f"_rz_{err}_{len(a.buf)}"
    a.test_rax_rax()
    a.jz(ok)
    a.mov_reg_imm64(RAX, err)
    a.jmp_label(epilog)
    a.label(ok)


def _spawn_thread(a: Asm64, iat: dict[str, int], h_rva: int, fn_lbl: str, ctx_rva: int) -> None:
    a.lea_reg_rva(RCX, h_rva)
    a.mov_reg_imm64(RDX, 0x1FFFFF)
    a.xor_reg_reg(R8)
    a.xor_reg_reg(R9)
    a.mov_reg_imm64(RAX, 0)
    a.mov_rsp_off_reg(0x20, RAX)
    a.lea_reg_label(RAX, fn_lbl)
    a.mov_rsp_off_reg(0x28, RAX)
    a.lea_reg_rva(RAX, ctx_rva)
    a.mov_rsp_off_reg(0x30, RAX)
    a.call_iat(iat["PsCreateSystemThread"])


def _join_handle(a: Asm64, iat: dict[str, int], h_rva: int, obj_rva: int) -> None:
    a.mov_rax_rva64(h_rva)
    a.mov_reg_reg(RCX, RAX)
    a.mov_reg_imm64(RDX, 0x1FFFFF)
    a.xor_reg_reg(R8)
    a.xor_reg_reg(R9)
    a.lea_reg_rva(RAX, obj_rva)
    a.mov_rsp_off_reg(0x20, RAX)
    a.mov_reg_imm64(RAX, 0)
    a.mov_rsp_off_reg(0x28, RAX)
    a.call_iat(iat["ObReferenceObjectByHandle"])

    a.mov_rax_rva64(obj_rva)
    a.mov_reg_reg(RCX, RAX)
    a.xor_reg_reg(RDX)
    a.xor_reg_reg(R8)
    a.xor_reg_reg(R9)
    a.mov_reg_imm64(RAX, 0)
    a.mov_rsp_off_reg(0x20, RAX)
    a.call_iat(iat["KeWaitForSingleObject"])

    a.mov_rax_rva64(obj_rva)
    a.mov_reg_reg(RCX, RAX)
    a.call_iat(iat["ObfDereferenceObject"])
    a.mov_rax_rva64(h_rva)
    a.mov_reg_reg(RCX, RAX)
    a.call_iat(iat["ZwClose"])


def _sleep_ms(a: Asm64, iat: dict[str, int], scratch_rva: int, ms: int) -> None:
    a.mov_reg_imm64(RAX, (-ms * 10_000) & 0xFFFFFFFFFFFFFFFF)
    a.mov_rva64_rax(scratch_rva)
    a.xor_reg_reg(RCX)
    a.xor_reg_reg(RDX)
    a.lea_reg_rva(R8, scratch_rva)
    a.call_iat(iat["KeDelayExecutionThread"])


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarRundownKQueueRunOnce(KevlarTestBase):
    def _assert_ok(self, summary: dict) -> None:
        self.assertTrue(summary.get("driver_entry_completed"), summary)
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)
        self.assertEqual(summary.get("unimplemented_stubs"), [], summary)

    def test_standard_and_cache_aware_rundown_cross_cpu(self) -> None:
        imports = [
            "ExInitializeRundownProtection", "ExReInitializeRundownProtection",
            "ExAcquireRundownProtection", "ExAcquireRundownProtectionEx",
            "ExReleaseRundownProtection", "ExReleaseRundownProtectionEx",
            "ExWaitForRundownProtectionRelease", "ExRundownCompleted",
            "ExfAcquireRundownProtection", "ExfReleaseRundownProtection",
            "ExSizeOfRundownProtectionCacheAware", "ExAllocateCacheAwareRundownProtection",
            "ExFreeCacheAwareRundownProtection", "ExInitializeRundownProtectionCacheAware",
            "ExReInitializeRundownProtectionCacheAware", "ExAcquireRundownProtectionCacheAware",
            "ExAcquireRundownProtectionCacheAwareEx", "ExReleaseRundownProtectionCacheAware",
            "ExReleaseRundownProtectionCacheAwareEx", "ExWaitForRundownProtectionReleaseCacheAware",
            "ExRundownCompletedCacheAware", "KeSetSystemAffinityThreadEx",
            "KeRevertToUserAffinityThreadEx", "PsCreateSystemThread", "PsTerminateSystemThread",
            "ObReferenceObjectByHandle", "ObfDereferenceObject", "KeWaitForSingleObject",
            "ZwClose", "KeDelayExecutionThread",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX); a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x50)
            # Standard rundown: Init -> Acquire(1) -> AcquireEx(3) => Count == 8
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExInitializeRundownProtection"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExAcquireRundownProtection"])
            _check_al(a, True, 0xC000A001, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 3); a.call_iat(iat["ExAcquireRundownProtectionEx"])
            _check_al(a, True, 0xC000A002, "epilog")
            a.mov_rax_rva64(0x3100); _check_eax(a, 8, 0xC000A003, "epilog")

            _spawn_thread(a, iat, 0x3120, "std_releaser", 0x3100)
            a.fail_if_nonzero_eax(1, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExWaitForRundownProtectionRelease"])
            _join_handle(a, iat, 0x3120, 0x3128)
            a.mov_rax_rva64(0x3100); _check_eax(a, 1, 0xC000A004, "epilog")

            # Single-slot underflow guard must clamp to 1 (EX_RUNDOWN_ACTIVE)
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 5); a.call_iat(iat["ExReleaseRundownProtectionEx"])
            a.mov_rax_rva64(0x3100); _check_eax(a, 1, 0xC000A005, "epilog")

            # Completed blocks ExfAcquire; ReInit reopens it
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExRundownCompleted"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExfAcquireRundownProtection"])
            _check_al(a, False, 0xC000A006, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExReInitializeRundownProtection"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExfAcquireRundownProtection"])
            _check_al(a, True, 0xC000A007, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExfReleaseRundownProtection"])

            # Cache-aware rundown size = 0x18 + 64 + N * 64 (4 CPUs => 0x158)
            a.call_iat(iat["ExSizeOfRundownProtectionCacheAware"])
            a.mov_reg_reg(R12, RAX)
            _check_eax(a, 0x18 + 64 + 4 * 64, 0xC000A010, "epilog")

            a.xor_reg_reg(RCX); a.mov_reg_imm64(RDX, 0x41434452)
            a.call_iat(iat["ExAllocateCacheAwareRundownProtection"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(RBX, RAX)

            # Cross-CPU: acquire(2) on CPU 0, release(2) on CPU 1
            a.mov_reg_imm64(RCX, 1); a.call_iat(iat["KeSetSystemAffinityThreadEx"]); a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, RBX); a.mov_reg_imm64(RDX, 2)
            a.call_iat(iat["ExAcquireRundownProtectionCacheAwareEx"])
            _check_al(a, True, 0xC000A011, "epilog")

            _mov_rva64_reg(a, 0x3180, RBX)
            _spawn_thread(a, iat, 0x3190, "ca_releaser", 0x3180)
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExWaitForRundownProtectionReleaseCacheAware"])
            _join_handle(a, iat, 0x3190, 0x3198)

            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExRundownCompletedCacheAware"])
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExAcquireRundownProtectionCacheAware"])
            _check_al(a, False, 0xC000A012, "epilog")
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExReInitializeRundownProtectionCacheAware"])
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExAcquireRundownProtectionCacheAware"])
            _check_al(a, True, 0xC000A013, "epilog")
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExReleaseRundownProtectionCacheAware"])
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExFreeCacheAwareRundownProtection"])
            a.mov_reg_reg(RCX, R13); a.call_iat(iat["KeRevertToUserAffinityThreadEx"])

            # Caller-allocated buffer at 0x3400
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ExInitializeRundownProtectionCacheAware"])
            a.mov_rax_rva64(0x3408); _check_rax_zero(a, 0xC000A014, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.call_iat(iat["ExAcquireRundownProtectionCacheAware"])
            _check_al(a, True, 0xC000A015, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.call_iat(iat["ExReleaseRundownProtectionCacheAware"])
            a.lea_reg_rva(RCX, 0x3400); a.call_iat(iat["ExWaitForRundownProtectionReleaseCacheAware"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50); a.pop_reg(R13); a.pop_reg(R12); a.pop_reg(RBX); a.ret()

            a.label("std_releaser")
            a.push_reg(RBX); a.sub_rsp(0x30); a.mov_reg_reg(RBX, RCX)
            _sleep_ms(a, iat, 0x3140, 30)
            a.mov_reg_reg(RCX, RBX); a.mov_reg_imm64(RDX, 3); a.call_iat(iat["ExReleaseRundownProtectionEx"])
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["ExReleaseRundownProtection"])
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30); a.pop_reg(RBX); a.ret()

            a.label("ca_releaser")
            a.push_reg(RBX); a.sub_rsp(0x30)
            _mov_rax_reg_mem(a, RCX, 0); a.mov_reg_reg(RBX, RAX)
            a.mov_reg_imm64(RCX, 2); a.call_iat(iat["KeSetSystemAffinityThreadEx"])
            _sleep_ms(a, iat, 0x31B0, 30)
            a.mov_reg_reg(RCX, RBX); a.mov_reg_imm64(RDX, 2); a.call_iat(iat["ExReleaseRundownProtectionCacheAwareEx"])
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30); a.pop_reg(RBX); a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), build_synthetic_sys(imports, build_code), extra_args=["--cpus", "4"])
            self._assert_ok(summary)

    def test_pushlock_try_acquire_and_aliases(self) -> None:
        imports = [
            "ExInitializePushLock", "ExTryAcquirePushLockExclusiveEx", "ExTryAcquirePushLockSharedEx",
            "ExReleasePushLockEx", "ExAcquirePushLockExclusive", "ExAcquirePushLockShared",
            "ExReleasePushLockExclusive", "ExReleasePushLockShared", "ExReleasePushLock",
            "ExfTryAcquirePushLockExclusive", "ExfTryAcquirePushLockShared",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x28)
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExInitializePushLock"])
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExTryAcquirePushLockExclusiveEx"])
            _check_al(a, True, 0xC000B001, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExfTryAcquirePushLockExclusive"])
            _check_al(a, False, 0xC000B002, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExTryAcquirePushLockSharedEx"])
            _check_al(a, False, 0xC000B003, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExReleasePushLockEx"])

            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExTryAcquirePushLockSharedEx"])
            _check_al(a, True, 0xC000B004, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExfTryAcquirePushLockShared"])
            _check_al(a, True, 0xC000B005, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExTryAcquirePushLockExclusiveEx"])
            _check_al(a, False, 0xC000B006, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.call_iat(iat["ExReleasePushLockEx"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExReleasePushLockShared"])
            a.mov_rax_rva64(0x3100); _check_rax_zero(a, 0xC000B007, "epilog")

            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExAcquirePushLockExclusive"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExReleasePushLockExclusive"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExAcquirePushLockShared"])
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["ExReleasePushLock"])
            a.mov_rax_rva64(0x3100); _check_rax_zero(a, 0xC000B008, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28); a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), build_synthetic_sys(imports, build_code))
            self._assert_ok(summary)

    def test_kqueue_layout_fifo_lifo_blocking_timeout_and_rundown(self) -> None:
        imports = [
            "KeInitializeQueue", "KeInsertQueue", "KeInsertHeadQueue", "KeRemoveQueue",
            "KeRundownQueue", "KeReadStateQueue", "PsCreateSystemThread", "PsTerminateSystemThread",
            "ObReferenceObjectByHandle", "ObfDereferenceObject", "KeWaitForSingleObject",
            "ZwClose", "KeDelayExecutionThread",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX); a.sub_rsp(0x40)
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 2); a.call_iat(iat["KeInitializeQueue"])
            a.mov_rax_rva64(0x3100); a.emit(b"\x25\xFF\xFF\xFF\x00")
            _check_eax(a, 0x00100004, 0xC000C001, "epilog")

            a.lea_reg_rva(RCX, 0x3100); a.lea_reg_rva(RDX, 0x3200); a.call_iat(iat["KeInsertQueue"])
            _check_eax(a, 0, 0xC000C002, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.lea_reg_rva(RDX, 0x3220); a.call_iat(iat["KeInsertQueue"])
            _check_eax(a, 1, 0xC000C003, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.lea_reg_rva(RDX, 0x3240); a.call_iat(iat["KeInsertHeadQueue"])
            _check_eax(a, 2, 0xC000C004, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["KeReadStateQueue"])
            _check_eax(a, 3, 0xC000C005, "epilog")

            for idx, rva in enumerate((0x3240, 0x3200, 0x3220)):
                a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["KeRemoveQueue"])
                _check_rax_rva(a, rva, 0xC000C010 + idx, "epilog")

            # Relative timeout returns STATUS_TIMEOUT (0x102)
            a.mov_reg_imm64(RAX, (-200_000) & 0xFFFFFFFFFFFFFFFF); a.mov_rva64_rax(0x3050)
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.lea_reg_rva(R8, 0x3050)
            a.call_iat(iat["KeRemoveQueue"]); _check_eax(a, 0x102, 0xC000C018, "epilog")

            # Blocking producer/consumer
            _spawn_thread(a, iat, 0x3160, "kq_producer", 0x3100); a.fail_if_nonzero_eax(1, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["KeRemoveQueue"])
            _check_rax_rva(a, 0x3260, 0xC000C019, "epilog")
            _join_handle(a, iat, 0x3160, 0x3168)

            # Detached circular list without sentinel
            a.lea_reg_rva(RCX, 0x3300); a.mov_reg_imm64(RDX, 1); a.call_iat(iat["KeInitializeQueue"])
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3380); a.call_iat(iat["KeInsertQueue"])
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x33A0); a.call_iat(iat["KeInsertQueue"])
            a.lea_reg_rva(RCX, 0x3300); a.call_iat(iat["KeRundownQueue"])
            _check_rax_rva(a, 0x3380, 0xC000C020, "epilog")
            a.mov_rax_rva64(0x3380); _check_rax_rva(a, 0x33A0, 0xC000C021, "epilog")
            a.mov_rax_rva64(0x33A0); _check_rax_rva(a, 0x3380, 0xC000C022, "epilog")

            # Waiter woken by KeRundownQueue gets 0x80
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 1); a.call_iat(iat["KeInitializeQueue"])
            _spawn_thread(a, iat, 0x3460, "kq_rundowner", 0x3400); a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["KeRemoveQueue"])
            _check_eax(a, 0x80, 0xC000C023, "epilog")
            _join_handle(a, iat, 0x3460, 0x3468)

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x40); a.pop_reg(RBX); a.ret()

            a.label("kq_producer")
            a.push_reg(RBX); a.sub_rsp(0x30); a.mov_reg_reg(RBX, RCX)
            _sleep_ms(a, iat, 0x3170, 30)
            a.mov_reg_reg(RCX, RBX); a.lea_reg_rva(RDX, 0x3260); a.call_iat(iat["KeInsertQueue"])
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30); a.pop_reg(RBX); a.ret()

            a.label("kq_rundowner")
            a.push_reg(RBX); a.sub_rsp(0x30); a.mov_reg_reg(RBX, RCX)
            _sleep_ms(a, iat, 0x3470, 30)
            a.mov_reg_reg(RCX, RBX); a.call_iat(iat["KeRundownQueue"])
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x30); a.pop_reg(RBX); a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), build_synthetic_sys(imports, build_code))
            self._assert_ok(summary)

    def test_try_queue_work_item_and_interlocked_lists(self) -> None:
        imports = [
            "ExTryQueueWorkItem", "ExInterlockedInsertHeadList", "ExInterlockedInsertTailList",
            "ExInterlockedRemoveHeadList", "ExInterlockedPushEntryList", "ExInterlockedPopEntryList",
            "KeInitializeSpinLock", "KeInitializeEvent", "KeSetEvent", "KeWaitForSingleObject",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX); a.sub_rsp(0x30)
            a.xor_reg_reg(RCX); a.xor_reg_reg(RDX); a.call_iat(iat["ExTryQueueWorkItem"])
            _check_al(a, False, 0xC000D001, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 9); a.call_iat(iat["ExTryQueueWorkItem"])
            _check_al(a, False, 0xC000D002, "epilog")

            a.lea_reg_rva(RCX, 0x3140); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["KeInitializeEvent"])
            a.lea_reg_label(RAX, "wi_fn"); a.mov_rva64_rax(0x3110)
            a.lea_reg_rva(RAX, 0x3140); a.mov_rva64_rax(0x3118)
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 9); a.call_iat(iat["ExTryQueueWorkItem"])
            _check_al(a, True, 0xC000D003, "epilog")

            a.lea_reg_rva(RCX, 0x3140); a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 0); a.mov_rsp_off_reg(0x20, RAX); a.call_iat(iat["KeWaitForSingleObject"])
            _cmp_rva32(a, 0x3180, 1); a.jz("wi_ok"); a.mov_reg_imm64(RAX, 0xC000D004); a.jmp_label("epilog")
            a.label("wi_ok")

            a.lea_reg_rva(RCX, 0x3280); a.call_iat(iat["KeInitializeSpinLock"])
            a.lea_reg_rva(RAX, 0x3200); a.mov_rva64_rax(0x3200); a.mov_rva64_rax(0x3208)
            a.lea_reg_rva(RCX, 0x3200); a.lea_reg_rva(RDX, 0x3280); a.call_iat(iat["ExInterlockedRemoveHeadList"])
            _check_rax_zero(a, 0xC000D005, "epilog")

            a.lea_reg_rva(RCX, 0x3200); a.lea_reg_rva(RDX, 0x3210); a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ExInterlockedInsertHeadList"]); _check_rax_zero(a, 0xC000D006, "epilog")
            a.lea_reg_rva(RCX, 0x3200); a.lea_reg_rva(RDX, 0x3220); a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ExInterlockedInsertHeadList"]); _check_rax_rva(a, 0x3210, 0xC000D007, "epilog")
            a.lea_reg_rva(RCX, 0x3200); a.lea_reg_rva(RDX, 0x3230); a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ExInterlockedInsertTailList"]); _check_rax_rva(a, 0x3210, 0xC000D008, "epilog")

            for idx, rva in enumerate((0x3220, 0x3210, 0x3230)):
                a.lea_reg_rva(RCX, 0x3200); a.lea_reg_rva(RDX, 0x3280); a.call_iat(iat["ExInterlockedRemoveHeadList"])
                _check_rax_rva(a, rva, 0xC000D010 + idx, "epilog")

            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3310); a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ExInterlockedPushEntryList"]); _check_rax_zero(a, 0xC000D020, "epilog")
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3320); a.lea_reg_rva(R8, 0x3280)
            a.call_iat(iat["ExInterlockedPushEntryList"]); _check_rax_rva(a, 0x3310, 0xC000D021, "epilog")
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3280); a.call_iat(iat["ExInterlockedPopEntryList"])
            _check_rax_rva(a, 0x3320, 0xC000D022, "epilog")
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3280); a.call_iat(iat["ExInterlockedPopEntryList"])
            _check_rax_rva(a, 0x3310, 0xC000D023, "epilog")
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_rva(RDX, 0x3280); a.call_iat(iat["ExInterlockedPopEntryList"])
            _check_rax_zero(a, 0xC000D024, "epilog")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x30); a.pop_reg(RBX); a.ret()

            a.label("wi_fn")
            a.sub_rsp(0x28); _mov_rva32_imm(a, 0x3180, 1)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.call_iat(iat["KeSetEvent"])
            a.add_rsp(0x28); a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), build_synthetic_sys(imports, build_code))
            self._assert_ok(summary)

    def test_rtl_run_once_multithread_unaligned_retry_check_and_async(self) -> None:
        imports = [
            "RtlRunOnceInitialize", "RtlRunOnceBeginInitialize", "RtlRunOnceComplete",
            "RtlRunOnceExecuteOnce", "PsCreateSystemThread", "PsTerminateSystemThread",
            "ObReferenceObjectByHandle", "ObfDereferenceObject", "KeWaitForSingleObject",
            "ZwClose", "KeDelayExecutionThread",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX); a.sub_rsp(0x48)
            # 1) 4-thread single-init race + CHECK_ONLY before/after
            # Per-worker slots (0x31A0 + i*0x18): [+0x00]=RunOncePtr, [+0x08]=PassedFlag, [+0x10]=InitCalledFlag
            # Zero cross-engine shared-memory writes (no guest lock xadd across separate Unicorn engines).
            a.lea_reg_rva(RCX, 0x3100); a.call_iat(iat["RtlRunOnceInitialize"])
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, 0x3108)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); _check_eax(a, 0xC0000001, 0xC000E001, "epilog")
            for i in range(4):
                slot_rva = 0x31A0 + i * 0x18
                a.lea_reg_rva(RAX, 0x3100); a.mov_rva64_rax(slot_rva)
                _spawn_thread(a, iat, 0x3120 + i * 8, "ro_worker", slot_rva)
                a.fail_if_nonzero_eax(10 + i, "epilog")
            for i in range(4):
                _join_handle(a, iat, 0x3120 + i * 8, 0x3150 + i * 8)

            # Sum per-worker InitCalledFlag (must == 1) and PassedFlag (must == 4) on main thread after joins.
            a.xor_reg_reg(RAX)
            for i in range(4):
                a.emit(b"\x03\x05" + struct.pack("<i", (0x31A0 + i * 0x18 + 0x10) - (a.rva + 6)))  # add eax, [rip+disp]
            _check_eax(a, 1, 0xC000E002, "epilog")
            a.xor_reg_reg(RAX)
            for i in range(4):
                a.emit(b"\x03\x05" + struct.pack("<i", (0x31A0 + i * 0x18 + 0x08) - (a.rva + 6)))  # add eax, [rip+disp]
            _check_eax(a, 4, 0xC000E003, "epilog")
            a.lea_reg_rva(RCX, 0x3100); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, 0x3108)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); a.fail_if_nonzero_eax(2, "epilog")
            _cmp_rva64_imm32(a, 0x3108, 0x12345678); a.jz("ro_cp"); a.mov_reg_imm64(RAX, 0xC000E004); a.jmp_label("epilog")
            a.label("ro_cp")

            # 2) Unaligned context error without wedging waiters
            a.lea_reg_rva(RCX, 0x3200); a.call_iat(iat["RtlRunOnceInitialize"])
            a.lea_reg_rva(RCX, 0x3200); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); _check_eax(a, 0x103, 0xC000E005, "epilog")
            _spawn_thread(a, iat, 0x3220, "ro_u_waiter", 0x3200); a.fail_if_nonzero_eax(20, "epilog")
            _sleep_ms(a, iat, 0x3240, 20)
            a.lea_reg_rva(RCX, 0x3200); a.xor_reg_reg(RDX); a.mov_reg_imm64(R8, 0x1235)
            a.call_iat(iat["RtlRunOnceComplete"]); _check_eax(a, 0xC000000D, 0xC000E006, "epilog")
            _join_handle(a, iat, 0x3220, 0x3228)
            _cmp_rva32(a, 0x3250, 1); a.jz("ro_uw"); a.mov_reg_imm64(RAX, 0xC000E007); a.jmp_label("epilog")
            a.label("ro_uw")

            # 3) Failed InitFn allows retry to succeed
            a.lea_reg_rva(RCX, 0x3300); a.call_iat(iat["RtlRunOnceInitialize"])
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_label(RDX, "ro_flaky"); a.xor_reg_reg(R8); a.lea_reg_rva(R9, 0x3308)
            a.call_iat(iat["RtlRunOnceExecuteOnce"]); _check_eax(a, 0xC0000001, 0xC000E008, "epilog")
            a.lea_reg_rva(RCX, 0x3300); a.lea_reg_label(RDX, "ro_flaky"); a.xor_reg_reg(R8); a.lea_reg_rva(R9, 0x3308)
            a.call_iat(iat["RtlRunOnceExecuteOnce"]); a.fail_if_nonzero_eax(3, "epilog")
            _cmp_rva64_imm32(a, 0x3308, 0x22223334); a.jz("ro_rk"); a.mov_reg_imm64(RAX, 0xC000E009); a.jmp_label("epilog")
            a.label("ro_rk")

            # 4) ASYNC race & sync/async mode mismatch
            a.lea_reg_rva(RCX, 0x3400); a.call_iat(iat["RtlRunOnceInitialize"])
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 2); a.lea_reg_rva(R8, 0x3408)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); _check_eax(a, 0x103, 0xC000E00A, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); _check_eax(a, 0xC000000D, 0xC000E00B, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 2); a.lea_reg_rva(R8, 0x3408)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); _check_eax(a, 0x103, 0xC000E00C, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 2); a.mov_reg_imm64(R8, 0x44440000)
            a.call_iat(iat["RtlRunOnceComplete"]); a.fail_if_nonzero_eax(4, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 2); a.mov_reg_imm64(R8, 0x55550000)
            a.call_iat(iat["RtlRunOnceComplete"]); _check_eax(a, 0xC0000001, 0xC000E00D, "epilog")
            a.lea_reg_rva(RCX, 0x3400); a.mov_reg_imm64(RDX, 1); a.lea_reg_rva(R8, 0x3408)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); a.fail_if_nonzero_eax(5, "epilog")
            _cmp_rva64_imm32(a, 0x3408, 0x44440000); a.jz("ro_aw"); a.mov_reg_imm64(RAX, 0xC000E00E); a.jmp_label("epilog")
            a.label("ro_aw")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x48); a.pop_reg(RBX); a.ret()

            a.label("ro_single_init")
            # (RCX=RunOnce, RDX=&worker_slot.InitCalledFlag, R8=OutCtx*)
            a.push_reg(RBX); a.push_reg(R12); a.sub_rsp(0x38)
            a.mov_reg_reg(R12, RDX); a.mov_reg_reg(RBX, R8)
            _sleep_ms(a, iat, 0x3190, 20)
            a.emit(b"\x41\xC7\x04\x24\x01\x00\x00\x00")  # mov dword ptr [r12], 1
            _store_ptr_val(a, RBX, 0x12345678)
            a.mov_reg_imm64(RAX, 1); a.add_rsp(0x38); a.pop_reg(R12); a.pop_reg(RBX); a.ret()

            a.label("ro_worker")
            # (RCX = &worker_slot: [+0x00]=RunOncePtr, [+0x08]=PassedFlag, [+0x10]=InitCalledFlag)
            a.push_reg(RBX); a.sub_rsp(0x30); a.mov_reg_reg(RBX, RCX)
            _mov_rax_reg_mem(a, RBX, 0); a.mov_reg_reg(RCX, RAX)
            a.lea_reg_label(RDX, "ro_single_init")
            a.emit(b"\x4C\x8D\x43\x10")  # lea r8, [rbx+0x10]
            a.emit(b"\x4C\x8D\x4C\x24\x20")  # lea r9, [rsp+0x20]
            a.call_iat(iat["RtlRunOnceExecuteOnce"])
            a.emit(b"\x85\xC0"); a.jnz("ro_wd")
            a.emit(b"\x48\x8B\x44\x24\x20"); a.cmp_eax_imm32(0x12345678); a.jnz("ro_wd")
            a.emit(b"\xC7\x43\x08\x01\x00\x00\x00")  # mov dword ptr [rbx+0x08], 1
            a.label("ro_wd")
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"]); a.add_rsp(0x30); a.pop_reg(RBX); a.ret()

            a.label("ro_u_waiter")
            a.sub_rsp(0x28); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["RtlRunOnceBeginInitialize"]); a.cmp_eax_imm32(0x103); a.jnz("ro_ud")
            _mov_rva32_imm(a, 0x3250, 1)
            a.lea_reg_rva(RCX, 0x3200); a.xor_reg_reg(RDX); a.mov_reg_imm64(R8, 0x66660000)
            a.call_iat(iat["RtlRunOnceComplete"])
            a.label("ro_ud")
            a.xor_reg_reg(RCX); a.call_iat(iat["PsTerminateSystemThread"]); a.add_rsp(0x28); a.ret()

            a.label("ro_flaky")
            a.emit(b"\x8B\x05" + struct.pack("<i", 0x3310 - (a.rva + 6)))  # mov eax, [0x3310]
            _inc_rva32(a, 0x3310)
            a.test_rax_rax(); a.jnz("ro_fk")
            a.xor_reg_reg(RAX); a.ret()
            a.label("ro_fk")
            a.mov_reg_imm64(RAX, 0x22223334); a.emit(b"\x49\x89\x00")
            a.mov_reg_imm64(RAX, 1); a.ret()
            return 0x1000

        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), build_synthetic_sys(imports, build_code))
            self._assert_ok(summary)


if __name__ == "__main__":
    unittest.main()
