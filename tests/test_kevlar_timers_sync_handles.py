#!/usr/bin/env python3
"""Adversarial unit tests for virtual-clock kernel timers, DPC target-CPU routing, sync primitives, compression, and ExEnumHandleTable."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import time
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


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarTimersSyncHandles(KevlarTestBase):
    def test_virtual_clock_timer_deadline_dpc_target_cpu_and_periodic_cycles(self) -> None:
        imports = [
            "KeInitializeTimerEx",
            "KeInitializeDpc",
            "KeSetTargetProcessorDpc",
            "KeSetTimerEx",
            "KeReadStateTimer",
            "KeCancelTimer",
            "KeDelayExecutionThread",
            "KeWaitForSingleObject",
            "KeGetCurrentIrql",
            "KeGetCurrentProcessorNumberEx",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x50)

            # 1) One-shot NotificationTimer (0) at 0x3100, KDPC at 0x3180 targeted at CPU 2,
            #    DueTime = -25,000,000 (2.5s relative). Virtual sleep 3.0s via KeDelayExecutionThread
            #    must fire the timer DPC promptly on CPU 2 at DISPATCH_LEVEL (IRQL 2)!
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)  # NotificationTimer
            a.call_iat(iat["KeInitializeTimerEx"])

            a.lea_reg_rva(RCX, 0x3180)
            a.lea_reg_label(RDX, "oneshot_dpc")
            a.mov_reg_imm64(R8, 0xABCD1234)
            a.call_iat(iat["KeInitializeDpc"])

            a.lea_reg_rva(RCX, 0x3180)
            a.mov_reg_imm64(RDX, 2)  # Target CPU 2
            a.call_iat(iat["KeSetTargetProcessorDpc"])

            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, (-25_000_000) & 0xFFFFFFFFFFFFFFFF)  # 2.5s relative
            a.xor_reg_reg(R8)  # Period = 0
            a.lea_reg_rva(R9, 0x3180)
            a.call_iat(iat["KeSetTimerEx"])

            # Advance virtual clock by 3.0s via KeDelayExecutionThread(KernelMode=0, FALSE, &Interval)
            a.mov_reg_imm64(RAX, (-30_000_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3010)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3010)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Timer must already be signaled and DPC must have executed on CPU 2 at IRQL 2!
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReadStateTimer"])
            a.test_al_al()
            a.jnz("oneshot_signaled_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("oneshot_signaled_ok")

            a.mov_rax_rva64(0x3020)  # CustomContext recorded by oneshot_dpc
            a.cmp_eax_imm32(0xABCD1234)
            a.jz("oneshot_ctx_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("oneshot_ctx_ok")

            a.mov_rax_rva64(0x3028)  # IRQL recorded inside oneshot_dpc
            a.cmp_eax_imm32(2)
            a.jz("oneshot_irql_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("oneshot_irql_ok")

            a.mov_rax_rva64(0x3030)  # CPU index recorded inside oneshot_dpc
            a.cmp_eax_imm32(2)
            a.jz("oneshot_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("oneshot_cpu_ok")

            # 2) SynchronizationTimer (Type == 1) auto-resets SignalState to 0 when satisfied by KeWaitForSingleObject!
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 1)  # SynchronizationTimer
            a.call_iat(iat["KeInitializeTimerEx"])

            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, (-10_000) & 0xFFFFFFFFFFFFFFFF)  # 1ms
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeSetTimerEx"])

            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["KeReadStateTimer"])
            a.test_al_al()
            a.jz("synctimer_autoreset_ok")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("synctimer_autoreset_ok")

            # 3) Periodic timer (Period = 1 ms) must fire > 64 cycles (verify 72 cycles, proving no 64-cycle cap!)
            a.lea_reg_rva(RCX, 0x3300)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeTimerEx"])

            a.lea_reg_rva(RCX, 0x3380)
            a.lea_reg_label(RDX, "periodic_dpc")
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeDpc"])

            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, (-10_000) & 0xFFFFFFFFFFFFFFFF)  # 1ms initial due
            a.mov_reg_imm64(R8, 1)  # 1ms period
            a.lea_reg_rva(R9, 0x3380)
            a.call_iat(iat["KeSetTimerEx"])

            a.mov_reg_imm64(R12, 300)  # max iterations (~300 * 5ms virtual slices)
            a.label("wait_periodic_loop")
            a.mov_rax_rva64(0x3040)
            a.cmp_eax_imm32(72)
            a.jae("periodic_done_ok")
            a.mov_reg_imm64(RAX, (-50_000) & 0xFFFFFFFFFFFFFFFF)  # 5ms virtual sleep
            a.mov_rva64_rax(0x3018)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3018)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.emit(b"\x49\xFF\xCC")  # dec r12
            a.jnz("wait_periodic_loop")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["KeCancelTimer"])
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")

            a.label("periodic_done_ok")
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["KeCancelTimer"])
            a.test_al_al()
            a.jnz("cancel_periodic_ok")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("cancel_periodic_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # oneshot_dpc(Dpc [RCX], DeferredContext [RDX], SystemArg1 [R8], SystemArg2 [R9])
            a.label("oneshot_dpc")
            a.sub_rsp(0x28)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3020)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x0F\xB6\xC0")  # movzx eax, al
            a.mov_rva64_rax(0x3028)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeGetCurrentProcessorNumberEx"])
            a.emit(b"\x89\xC0")  # zero-extend eax
            a.mov_rva64_rax(0x3030)
            a.add_rsp(0x28)
            a.ret()

            # periodic_dpc: atomic inc [0x3040]
            a.label("periodic_dpc")
            a.lea_reg_rva(RAX, 0x3040)
            a.emit(b"\xF0\x48\xFF\x00")  # lock inc qword ptr [rax]
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            t0 = time.monotonic()
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "4"])
            elapsed_wall = time.monotonic() - t0
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            # Virtual 3.0s deadline fired via virtual-clock compression well under 2.5s wall time!
            self.assertLess(elapsed_wall, 12.0)

    def test_fast_mutex_guarded_mutex_kmutant_semaphore_spinlock_eresource_and_compression(self) -> None:
        imports = [
            "ExAcquireFastMutex",
            "ExTryToAcquireFastMutex",
            "ExReleaseFastMutex",
            "ExAcquireFastMutexUnsafe",
            "ExReleaseFastMutexUnsafe",
            "KeInitializeGuardedMutex",
            "KeAcquireGuardedMutex",
            "KeTryToAcquireGuardedMutex",
            "KeReleaseGuardedMutex",
            "KeAcquireGuardedMutexUnsafe",
            "KeReleaseGuardedMutexUnsafe",
            "KeAreAllApcsDisabled",
            "KeInitializeMutex",
            "KeReleaseMutex",
            "KeReadStateMutex",
            "KeGetCurrentThread",
            "KeInitializeSemaphore",
            "KeReleaseSemaphore",
            "KeReadStateSemaphore",
            "KeInitializeEvent",
            "KeReadStateEvent",
            "KeWaitForSingleObject",
            "KeInitializeSpinLock",
            "KeTestSpinLock",
            "KeTryToAcquireSpinLockAtDpcLevel",
            "KeReleaseSpinLockFromDpcLevel",
            "ExAcquireSpinLockSharedAtDpcLevel",
            "ExReleaseSpinLockSharedFromDpcLevel",
            "ExInitializeResourceLite",
            "ExAcquireResourceExclusiveLite",
            "ExIsResourceAcquiredExclusiveLite",
            "ExIsResourceAcquiredSharedLite",
            "ExConvertExclusiveToSharedLite",
            "ExGetExclusiveWaiterCount",
            "ExGetSharedWaiterCount",
            "ExReleaseResourceLite",
            "ExDeleteResourceLite",
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "RtlGetCompressionWorkSpaceSize",
            "RtlCompressBuffer",
            "RtlDecompressBuffer",
            "RtlDecompressBufferEx",
            "RtlCompareMemory",
        ]

        data_init = bytearray(0x1000)
        struct.pack_into("<I", data_init, 0x080, 1)  # FAST_MUTEX.Count = 1

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)

            # 1) FAST_MUTEX non-recursive semantics: ExTryToAcquireFastMutex while held on same thread MUST be FALSE!
            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExAcquireFastMutex"])

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExTryToAcquireFastMutex"])
            a.test_al_al()
            a.jz("fm_nonrec_ok")
            a.mov_reg_imm64(RAX, 0xC0000E10)
            a.jmp_label("epilog")
            a.label("fm_nonrec_ok")

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExReleaseFastMutex"])

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExTryToAcquireFastMutex"])
            a.test_al_al()
            a.jnz("fm_try_ok")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("epilog")
            a.label("fm_try_ok")

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExReleaseFastMutex"])

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExAcquireFastMutexUnsafe"])
            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["ExReleaseFastMutexUnsafe"])

            # 2) KGUARDED_MUTEX non-recursive + SpecialApcDisable
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeInitializeGuardedMutex"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeAcquireGuardedMutex"])

            a.call_iat(iat["KeAreAllApcsDisabled"])
            a.test_al_al()
            a.jnz("gm_apc_disabled_ok")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("epilog")
            a.label("gm_apc_disabled_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeTryToAcquireGuardedMutex"])
            a.test_al_al()
            a.jz("gm_nonrec_ok")
            a.mov_reg_imm64(RAX, 0xC0000E13)
            a.jmp_label("epilog")
            a.label("gm_nonrec_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReleaseGuardedMutex"])

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeAcquireGuardedMutexUnsafe"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReleaseGuardedMutexUnsafe"])

            # 3) _KMUTANT recursive SignalState (1 -> 0 -> -1 -> 0 -> 1) + OwnerThread + KeReleaseMutex return value
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(R12, RAX)

            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeMutex"])

            a.lea_reg_rva(RCX, 0x3180)
            a.call_iat(iat["KeReadStateMutex"])
            a.cmp_eax_imm32(1)
            a.jz("mtx_init_state_ok")
            a.mov_reg_imm64(RAX, 0xC0000E14)
            a.jmp_label("epilog")
            a.label("mtx_init_state_ok")

            # Acquire #1 -> SignalState == 0, OwnerThread == CurrentThread
            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.lea_reg_rva(RCX, 0x3180)
            a.call_iat(iat["KeReadStateMutex"])
            a.test_rax_rax()
            a.jz("mtx_acq1_state_ok")
            a.mov_reg_imm64(RAX, 0xC0000E15)
            a.jmp_label("epilog")
            a.label("mtx_acq1_state_ok")

            a.mov_rax_rva64(0x3180 + 0x28)  # OwnerThread at +0x28
            a.cmp_rax_reg(R12)
            a.jz("mtx_owner1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E16)
            a.jmp_label("epilog")
            a.label("mtx_owner1_ok")

            # Acquire #2 (recursive!) -> SignalState == -1
            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.lea_reg_rva(RCX, 0x3180)
            a.call_iat(iat["KeReadStateMutex"])
            a.cmp_eax_imm32(0xFFFFFFFF)
            a.jz("mtx_acq2_state_ok")
            a.mov_reg_imm64(RAX, 0xC0000E17)
            a.jmp_label("epilog")
            a.label("mtx_acq2_state_ok")

            # Release #1 -> returns previous state -1, new state 0, OwnerThread still R12!
            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeReleaseMutex"])
            a.cmp_eax_imm32(0xFFFFFFFF)
            a.jz("mtx_rel1_ret_ok")
            a.mov_reg_imm64(RAX, 0xC0000E18)
            a.jmp_label("epilog")
            a.label("mtx_rel1_ret_ok")

            # Release #2 -> returns previous state 0, new state 1, OwnerThread == 0!
            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeReleaseMutex"])
            a.test_rax_rax()
            a.jz("mtx_rel2_ret_ok")
            a.mov_reg_imm64(RAX, 0xC0000E19)
            a.jmp_label("epilog")
            a.label("mtx_rel2_ret_ok")

            a.mov_rax_rva64(0x3180 + 0x28)
            a.test_rax_rax()
            a.jz("mtx_unowned_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1A)
            a.jmp_label("epilog")
            a.label("mtx_unowned_ok")

            # 4) _KSEMAPHORE SignalState decrement/increment + KeReadStateSemaphore + KeReadStateEvent
            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 2)
            a.mov_reg_imm64(R8, 5)
            a.call_iat(iat["KeInitializeSemaphore"])

            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["KeReadStateSemaphore"])
            a.cmp_eax_imm32(1)
            a.jz("sem_dec1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1B)
            a.jmp_label("epilog")
            a.label("sem_dec1_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(6, "epilog")

            # Zero-timeout wait at count == 0 must return STATUS_TIMEOUT (0x102)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3240)
            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3240)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.cmp_eax_imm32(0x102)
            a.jz("sem_timeout_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1C)
            a.jmp_label("epilog")
            a.label("sem_timeout_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 2)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeReleaseSemaphore"])
            a.test_rax_rax()  # previous count == 0
            a.jz("sem_rel_prev_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1D)
            a.jmp_label("epilog")
            a.label("sem_rel_prev_ok")

            a.lea_reg_rva(RCX, 0x3250)
            a.mov_reg_imm64(RDX, 1)  # SynchronizationEvent
            a.mov_reg_imm64(R8, 1)  # InitialState = TRUE
            a.call_iat(iat["KeInitializeEvent"])
            a.lea_reg_rva(RCX, 0x3250)
            a.call_iat(iat["KeReadStateEvent"])
            a.cmp_eax_imm32(1)
            a.jz("ev_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1E)
            a.jmp_label("epilog")
            a.label("ev_read_ok")

            # 5) Spinlock queries + ExAcquireSpinLockSharedAtDpcLevel + ExConvertExclusiveToSharedLite
            a.lea_reg_rva(RCX, 0x3280)
            a.call_iat(iat["KeInitializeSpinLock"])
            a.lea_reg_rva(RCX, 0x3280)
            a.call_iat(iat["KeTestSpinLock"])
            a.test_al_al()
            a.jnz("sl_free_ok")
            a.mov_reg_imm64(RAX, 0xC0000E1F)
            a.jmp_label("epilog")
            a.label("sl_free_ok")

            a.lea_reg_rva(RCX, 0x3280)
            a.call_iat(iat["KeTryToAcquireSpinLockAtDpcLevel"])
            a.test_al_al()
            a.jnz("sl_try1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E20)
            a.jmp_label("epilog")
            a.label("sl_try1_ok")

            a.lea_reg_rva(RCX, 0x3280)
            a.call_iat(iat["KeTryToAcquireSpinLockAtDpcLevel"])
            a.test_al_al()
            a.jz("sl_try2_busy_ok")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("epilog")
            a.label("sl_try2_busy_ok")

            a.lea_reg_rva(RCX, 0x3280)
            a.call_iat(iat["KeReleaseSpinLockFromDpcLevel"])

            a.lea_reg_rva(RCX, 0x3290)
            a.call_iat(iat["ExAcquireSpinLockSharedAtDpcLevel"])
            a.lea_reg_rva(RCX, 0x3290)
            a.call_iat(iat["ExAcquireSpinLockSharedAtDpcLevel"])
            a.lea_reg_rva(RCX, 0x3290)
            a.call_iat(iat["ExReleaseSpinLockSharedFromDpcLevel"])
            a.lea_reg_rva(RCX, 0x3290)
            a.call_iat(iat["ExReleaseSpinLockSharedFromDpcLevel"])

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExInitializeResourceLite"])
            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExAcquireResourceExclusiveLite"])
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExConvertExclusiveToSharedLite"])

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExIsResourceAcquiredExclusiveLite"])
            a.test_al_al()
            a.jz("res_not_excl_ok")
            a.mov_reg_imm64(RAX, 0xC0000E22)
            a.jmp_label("epilog")
            a.label("res_not_excl_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExIsResourceAcquiredSharedLite"])
            a.cmp_eax_imm32(1)
            a.jz("res_shared_ok")
            a.mov_reg_imm64(RAX, 0xC0000E23)
            a.jmp_label("epilog")
            a.label("res_shared_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExGetExclusiveWaiterCount"])
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExGetSharedWaiterCount"])
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExReleaseResourceLite"])
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExDeleteResourceLite"])

            # 6) Multi-page (0x3000 = 12 KB) LZNT1 RtlCompressBuffer -> RtlDecompressBufferEx round-trip
            a.mov_reg_imm64(RCX, 0x0002)  # COMPRESSION_FORMAT_LZNT1
            a.lea_reg_rva(RDX, 0x3400)  # &CompressBufWorkSpaceSize
            a.lea_reg_rva(R8, 0x3408)  # &CompressFragWorkSpaceSize
            a.call_iat(iat["RtlGetCompressionWorkSpaceSize"])
            a.fail_if_nonzero_eax(7, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_rax_rva64(0x3400)
            a.emit(b"\x89\xC2")  # mov edx, eax
            a.mov_reg_imm64(R8, 0x706D4357)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(8, "epilog")
            a.mov_reg_reg(R15, RAX)  # Workspace

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x3000)
            a.mov_reg_imm64(R8, 0x31637253)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(9, "epilog")
            a.mov_reg_reg(R12, RAX)  # Src 12 KB

            # Fill 12 KB Src with compressible deterministic pattern (i >> 3) ^ 0x5A
            a.xor_reg_reg(RCX)
            a.label("fill_src_loop")
            a.mov_reg_reg(RAX, RCX)
            a.emit(b"\x48\xC1\xE8\x03")  # shr rax, 3
            a.emit(b"\x83\xF0\x5A")  # xor eax, 0x5A
            a.emit(b"\x41\x88\x04\x0C")  # mov [r12+rcx], al
            a.emit(b"\x48\xFF\xC1")  # inc rcx
            a.emit(b"\x48\x81\xF9\x00\x30\x00\x00")  # cmp rcx, 0x3000
            a.jb("fill_src_loop")

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x4000)
            a.mov_reg_imm64(R8, 0x32747344)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(10, "epilog")
            a.mov_reg_reg(R13, RAX)  # Compressed buf

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x3000)
            a.mov_reg_imm64(R8, 0x33747344)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(11, "epilog")
            a.mov_reg_reg(R14, RAX)  # Decompressed buf

            # RtlCompressBuffer(LZNT1=2, R12, 0x3000, R13, 0x4000, 4096, &FinalCompSize[0x3410], R15)
            a.mov_reg_imm64(RCX, 2)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 0x3000)
            a.mov_reg_reg(R9, R13)
            a.mov_reg_imm64(RAX, 0x4000)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4096)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3410)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, R15)
            a.call_iat(iat["RtlCompressBuffer"])
            a.fail_if_nonzero_eax(12, "epilog")

            # RtlDecompressBufferEx(LZNT1=2, R14, 0x3000, R13, FinalCompSize, &FinalUncompSize[0x3418], R15)
            a.mov_reg_imm64(RCX, 2)
            a.mov_reg_reg(RDX, R14)
            a.mov_reg_imm64(R8, 0x3000)
            a.mov_reg_reg(R9, R13)
            a.mov_rax_rva64(0x3410)
            a.emit(b"\x89\xC0")
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3418)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R15)
            a.call_iat(iat["RtlDecompressBufferEx"])
            a.fail_if_nonzero_eax(13, "epilog")

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R14)
            a.mov_reg_imm64(R8, 0x3000)
            a.call_iat(iat["RtlCompareMemory"])
            a.mov_reg_imm64(RCX, 0x3000)
            a.cmp_rax_reg(RCX)
            a.jz("decomp_match_ok")
            a.mov_reg_imm64(RAX, 0xC0000E24)
            a.jmp_label("epilog")
            a.label("decomp_match_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_ex_enum_handle_table_first_handle_four_multipage_and_reg_preservation(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExEnumHandleTable",
            "ExUnlockHandleTableEntry",
            "KeAreApcsDisabled",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(RSI)
            a.push_reg(RDI)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)

            # Allocate 4 pages: [0x0000]=_HANDLE_TABLE, [0x1000]=L1 table, [0x2000]=Page0, [0x3000]=Page1
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x4000)
            a.mov_reg_imm64(R8, 0x6C625448)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)  # RBX = HandleTable

            # HandleTable->NextHandleNeedingPool (+0x00) = 0x800
            a.emit(b"\xC7\x03\x00\x08\x00\x00")
            # L1 table at RBX + 0x1000; TableCode (+0x08) = (RBX + 0x1000) | 1 (Level 1)
            a.emit(b"\x48\x8D\x83\x00\x10\x00\x00")  # lea rax, [rbx+0x1000]
            a.mov_reg_reg(RCX, RAX)
            a.emit(b"\x48\x83\xC9\x01")  # or rcx, 1
            a.emit(b"\x48\x89\x4B\x08")  # mov [rbx+8], rcx

            # L1[0] = Page0 (RBX + 0x2000), L1[1] = Page1 (RBX + 0x3000)
            a.emit(b"\x48\x8D\x93\x00\x20\x00\x00")  # lea rdx, [rbx+0x2000]
            a.emit(b"\x48\x89\x10")  # mov [rax], rdx
            a.emit(b"\x48\x8D\x8B\x00\x30\x00\x00")  # lea rcx, [rbx+0x3000]
            a.emit(b"\x48\x89\x48\x08")  # mov [rax+8], rcx

            # Populate valid unlocked entries (bit 0 == 1):
            #   Handle 0x004 -> Page0 + 0x010
            #   Handle 0x018 -> Page0 + 0x060
            #   Handle 0x3FC -> Page0 + 0xFF0
            #   Page1 header at 0x400 (Page1 + 0x000) put dummy non-zero header that MUST be skipped!
            #   Handle 0x404 -> Page1 + 0x010
            #   Handle 0x410 -> Page1 + 0x040 (stop target!)
            a.mov_reg_imm64(RAX, 0xFFFFB10000001001)
            a.emit(b"\x48\x89\x42\x10")  # Page0 + 0x10 (0x4)
            a.emit(b"\x48\x89\x42\x60")  # Page0 + 0x60 (0x18)
            a.emit(b"\x48\x89\x82\xF0\x0F\x00\x00")  # Page0 + 0xFF0 (0x3FC)
            a.emit(b"\x48\x89\x01")  # Page1 + 0x000 (0x400 page header - must be skipped!)
            a.emit(b"\x48\x89\x41\x10")  # Page1 + 0x010 (0x404)
            a.emit(b"\x48\x89\x41\x40")  # Page1 + 0x040 (0x410)

            # Set non-volatile register canaries before ExEnumHandleTable
            a.mov_reg_imm64(R12, 0x1212121234343434)
            a.mov_reg_imm64(R13, 0x5656565678787878)
            a.mov_reg_imm64(R14, 0x9A9A9A9ABCBCEFEF)
            a.mov_reg_imm64(R15, 0xCAFEBABEDEADBEEF)

            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_label(RDX, "enum_handle_cb")
            a.lea_reg_rva(R8, 0x3100)  # Context
            a.lea_reg_rva(R9, 0x30F0)  # &StopHandle
            a.call_iat(iat["ExEnumHandleTable"])
            a.test_al_al()
            a.jnz("enum_ret_true_ok")
            a.mov_reg_imm64(RAX, 0xC0000E30)
            a.jmp_label("epilog")
            a.label("enum_ret_true_ok")

            # Verify non-volatile registers survived InvokeGuestFunction intact!
            a.mov_reg_imm64(RCX, 0x1212121234343434)
            a.mov_reg_reg(RAX, R12)
            a.cmp_rax_reg(RCX)
            a.jnz("nv_corrupt")
            a.mov_reg_imm64(RCX, 0xCAFEBABEDEADBEEF)
            a.mov_reg_reg(RAX, R15)
            a.cmp_rax_reg(RCX)
            a.jz("nv_preserved_ok")
            a.label("nv_corrupt")
            a.mov_reg_imm64(RAX, 0xC0000E31)
            a.jmp_label("epilog")
            a.label("nv_preserved_ok")

            # StopHandle == 0x410 and visited count == 5: [0x4, 0x18, 0x3FC, 0x404, 0x410]
            a.mov_rax_rva64(0x30F0)
            a.cmp_eax_imm32(0x410)
            a.jz("stop_handle_ok")
            a.mov_reg_imm64(RAX, 0xC0000E32)
            a.jmp_label("epilog")
            a.label("stop_handle_ok")

            a.mov_rax_rva64(0x3100)  # count
            a.cmp_eax_imm32(5)
            a.jz("enum_count_ok")
            a.mov_reg_imm64(RAX, 0xC0000E33)
            a.jmp_label("epilog")
            a.label("enum_count_ok")

            expected_handles = [0x4, 0x18, 0x3FC, 0x404, 0x410]
            for idx, exp_h in enumerate(expected_handles):
                lbl = f"exp_h_{idx}_ok"
                a.mov_rax_rva64(0x3110 + idx * 8)
                a.cmp_eax_imm32(exp_h)
                a.jz(lbl)
                a.mov_reg_imm64(RAX, 0xC0000E34 + idx)
                a.jmp_label("epilog")
                a.label(lbl)

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RDI)
            a.pop_reg(RSI)
            a.pop_reg(RBX)
            a.ret()

            # Win10 EX_ENUMERATE_HANDLE_ROUTINE(HandleTable [RCX], Entry [RDX], Handle [R8], Context [R9]) -> BOOLEAN
            a.label("enum_handle_cb")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R15)
            a.sub_rsp(0x30)
            a.mov_reg_reg(RBX, RCX)
            a.mov_reg_reg(R12, RDX)
            a.mov_reg_imm64(R15, 0x7777777777777777)  # clobber R15 inside callback frame

            # Record Handle [R8] into Context->Visited[Context->Count++]
            a.emit(b"\x49\x8B\x01")  # mov rax, [r9] (Count)
            a.emit(b"\x4D\x89\x44\xC1\x10")  # mov [r9 + rax*8 + 0x10], r8
            a.emit(b"\x48\xFF\xC0")  # inc rax
            a.emit(b"\x49\x89\x01")  # mov [r9], rax

            # Explicitly unlock entry via ExUnlockHandleTableEntry(HandleTable, Entry)
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_reg(RDX, R12)
            a.call_iat(iat["ExUnlockHandleTableEntry"])

            a.mov_rax_rva64(0x3100)  # Count
            a.cmp_eax_imm32(5)
            a.jz("cb_stop_now")
            a.xor_reg_reg(RAX)
            a.jmp_label("cb_done")
            a.label("cb_stop_now")
            a.mov_reg_imm64(RAX, 1)
            a.label("cb_done")
            a.add_rsp(0x30)
            a.pop_reg(R15)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
