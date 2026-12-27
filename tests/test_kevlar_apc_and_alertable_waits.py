#!/usr/bin/env python3
"""Unit tests for KEVLAR deferred per-thread APC queueing, masking, cross-thread routing, alertable waits, and thread rundown."""
from __future__ import annotations

import json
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
class TestKevlarApcAndAlertableWaits(KevlarTestBase):
    def test_masked_normal_vs_special_kernel_apcs_and_remove_queue_apc(self) -> None:
        """Verify Normal vs Special Kernel APC masking across Critical/Guarded regions, IRQL, FastMutex, inline CR8, and KeRemoveQueueApc."""
        imports = [
            "KeGetCurrentThread",
            "KeInitializeApc",
            "KeInsertQueueApc",
            "KeRemoveQueueApc",
            "KeEnterCriticalRegion",
            "KeLeaveCriticalRegion",
            "KeEnterGuardedRegion",
            "KeLeaveGuardedRegion",
            "KfRaiseIrql",
            "KeLowerIrql",
            "ExAcquireFastMutex",
            "ExReleaseFastMutex",
        ]

        # .data layout (0x3000..0x3FFF):
        # 0x3000..0x307F : Normal _KAPC (0x58 bytes)
        # 0x3080..0x30FF : Special _KAPC (0x58 bytes)
        # 0x3100..0x313F : _FAST_MUTEX (0x38 bytes, Count=1 at +0x00)
        # 0x3200         : gNormalKernelHits
        # 0x3208         : gNormalBodyHits
        # 0x3210         : gNormalSeenCtx
        # 0x3218         : gSpecialKernelHits
        data_init = bytearray(0x400)
        data_init[0x100:0x104] = (1).to_bytes(4, "little")  # FastMutex.Count = 1 (FM_LOCK_BIT)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)

            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_reg_reg(R12, RAX)  # R12 = CurrentThread

            # 1) Enter Critical Region (KernelApcDisable = -1): Normal Kernel APC must defer, Special Kernel APC must deliver!
            a.call_iat(iat["KeEnterCriticalRegion"])

            # KeInitializeApc(&NormalApc, CurThread, 0, norm_krn, 0, norm_body, KernelMode=0, 0x1111)
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "norm_kernel_routine")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)  # RundownRoutine = NULL
            a.lea_reg_label(RAX, "norm_body_routine")
            a.mov_rsp_off_reg(0x28, RAX)  # NormalRoutine
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)  # ApcMode = KernelMode (0)
            a.mov_reg_imm64(RAX, 0x1111)
            a.mov_rsp_off_reg(0x38, RAX)  # NormalContext
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0xA1)
            a.mov_reg_imm64(R8, 0xB2)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("norm_queued_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("epilog")
            a.label("norm_queued_ok")

            # Must still be deferred while in critical region!
            a.mov_rax_rva64(0x3200)
            a.test_rax_rax()
            a.jz("norm_deferred_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("epilog")
            a.label("norm_deferred_ok")

            # Queue Special Kernel APC (NormalRoutine = NULL) while still in CriticalRegion -> MUST run immediately!
            a.lea_reg_rva(RCX, 0x3080)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "spec_kernel_routine")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)  # NormalRoutine = NULL -> Special Kernel APC
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("spec_crit_ins_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("epilog")
            a.label("spec_crit_ins_ok")

            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(1)
            a.jz("spec_ran_in_crit")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("epilog")
            a.label("spec_ran_in_crit")

            # Normal APC still deferred
            a.mov_rax_rva64(0x3208)
            a.test_rax_rax()
            a.jz("norm_still_deferred")
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("epilog")
            a.label("norm_still_deferred")

            # Leave Critical Region -> Normal Kernel APC must drain immediately, with KernelRoutine rewriting NormalContext to 0x7777!
            a.call_iat(iat["KeLeaveCriticalRegion"])

            a.mov_rax_rva64(0x3200)
            a.cmp_eax_imm32(1)
            a.jz("norm_krn_drained")
            a.mov_reg_imm64(RAX, 0xC0000E06)
            a.jmp_label("epilog")
            a.label("norm_krn_drained")

            a.mov_rax_rva64(0x3208)
            a.cmp_eax_imm32(1)
            a.jz("norm_body_drained")
            a.mov_reg_imm64(RAX, 0xC0000E07)
            a.jmp_label("epilog")
            a.label("norm_body_drained")

            a.mov_rax_rva64(0x3210)
            a.cmp_eax_imm32(0x7777)
            a.jz("norm_ctx_mutated_ok")
            a.mov_reg_imm64(RAX, 0xC0000E08)
            a.jmp_label("epilog")
            a.label("norm_ctx_mutated_ok")

            # 2) Enter Guarded Region (SpecialApcDisable = -1): Special Kernel APC must defer, test KeRemoveQueueApc, re-insert, then drain on KeLeaveGuardedRegion!
            a.call_iat(iat["KeEnterGuardedRegion"])
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("spec_guard_queued")
            a.mov_reg_imm64(RAX, 0xC0000E09)
            a.jmp_label("epilog")
            a.label("spec_guard_queued")

            # Duplicate insert while already queued must return FALSE
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jz("dup_insert_rejected")
            a.mov_reg_imm64(RAX, 0xC0000E0A)
            a.jmp_label("epilog")
            a.label("dup_insert_rejected")

            # Must still have gSpecialKernelHits == 1
            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(1)
            a.jz("spec_deferred_in_guarded")
            a.mov_reg_imm64(RAX, 0xC0000E0B)
            a.jmp_label("epilog")
            a.label("spec_deferred_in_guarded")

            # KeRemoveQueueApc(&SpecialApc) -> TRUE, second remove -> FALSE
            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["KeRemoveQueueApc"])
            a.test_al_al()
            a.jnz("remove_ok")
            a.mov_reg_imm64(RAX, 0xC0000E0C)
            a.jmp_label("epilog")
            a.label("remove_ok")

            a.lea_reg_rva(RCX, 0x3080)
            a.call_iat(iat["KeRemoveQueueApc"])
            a.test_al_al()
            a.jz("second_remove_false")
            a.mov_reg_imm64(RAX, 0xC0000E0D)
            a.jmp_label("epilog")
            a.label("second_remove_false")

            # Re-queue and leave guarded region -> gSpecialKernelHits becomes 2
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.call_iat(iat["KeLeaveGuardedRegion"])

            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(2)
            a.jz("spec_drained_after_guarded")
            a.mov_reg_imm64(RAX, 0xC0000E0E)
            a.jmp_label("epilog")
            a.label("spec_drained_after_guarded")

            # 3) FastMutex (raises IRQL to APC_LEVEL = 1) + ExReleaseFastMutex (lowers to PASSIVE_LEVEL = 0)
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExAcquireFastMutex"])
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(2)
            a.jz("spec_deferred_in_fmutex")
            a.mov_reg_imm64(RAX, 0xC0000E0F)
            a.jmp_label("epilog")
            a.label("spec_deferred_in_fmutex")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["ExReleaseFastMutex"])
            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(3)
            a.jz("spec_drained_after_fmutex")
            a.mov_reg_imm64(RAX, 0xC0000E10)
            a.jmp_label("epilog")
            a.label("spec_drained_after_fmutex")

            # 4) Inline MOV CR8, RAX (raise to 1, queue APC, lower to 0 via inline MOV CR8, RAX -> drains!)
            a.mov_reg_imm64(RAX, 1)
            a.emit(b"\x44\x0F\x22\xC0")  # mov cr8, rax
            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(3)
            a.jz("spec_deferred_in_cr8")
            a.mov_reg_imm64(RAX, 0xC0000E11)
            a.jmp_label("epilog")
            a.label("spec_deferred_in_cr8")

            a.xor_reg_reg(RAX)
            a.emit(b"\x44\x0F\x22\xC0")  # mov cr8, rax -> triggers APC drain!
            a.mov_rax_rva64(0x3218)
            a.cmp_eax_imm32(4)
            a.jz("spec_drained_after_cr8")
            a.mov_reg_imm64(RAX, 0xC0000E12)
            a.jmp_label("epilog")
            a.label("spec_drained_after_cr8")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # PKKERNEL_ROUTINE(Apc=RCX, &NormalRoutine=RDX, &NormalContext=R8, &SysArg1=R9, &SysArg2=[rsp+0x28])
            a.label("norm_kernel_routine")
            a.mov_rax_rva64(0x3200)
            a.emit(b"\x48\xFF\xC0")  # inc rax
            a.mov_rva64_rax(0x3200)
            # Rewrite *NormalContext = 0x7777
            a.mov_reg_imm64(RAX, 0x7777)
            a.emit(b"\x49\x89\x00")  # mov [r8], rax
            a.ret()

            # PKNORMAL_ROUTINE(NormalContext=RCX, SysArg1=RDX, SysArg2=R8)
            a.label("norm_body_routine")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3210)
            a.mov_rax_rva64(0x3208)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3208)
            a.ret()

            a.label("spec_kernel_routine")
            a.mov_rax_rva64(0x3218)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3218)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_cross_thread_apc_routing_and_alertable_wait_wakeups(self) -> None:
        """Verify cross-thread KeInsertQueueApc executes on target worker ETHREAD, and KeAlertThread / User APC wake alertable waits with STATUS_ALERTED / STATUS_USER_APC."""
        imports = [
            "KeGetCurrentThread",
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "KeDelayExecutionThread",
            "KeInitializeApc",
            "KeInsertQueueApc",
            "KeAlertThread",
            "KeTestAlertThread",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwWaitForSingleObject",
            "ZwClose",
        ]

        # .data layout (0x3000..0x33FF):
        # 0x3000..0x301F : ReadyEvent1 (SynchronizationEvent = 1)
        # 0x3020..0x303F : NeverEvent  (NotificationEvent = 0, never signaled)
        # 0x3040..0x305F : ReadyEvent2 (SynchronizationEvent = 1)
        # 0x3060..0x307F : Step2GoEvent(SynchronizationEvent = 1)
        # 0x3080..0x30DF : CrossThreadSpecialApc
        # 0x3100..0x315F : CrossThreadUserApc
        # 0x3180         : WorkerThreadHandle
        # 0x3188         : WorkerEthreadPtr
        # 0x3190         : Delay5Sec (-50_000_000 = -5s)
        # 0x3198         : Delay50Ms (-500_000 = -50ms)
        # 0x3200         : WorkerWait1Status (expect STATUS_ALERTED = 0x101)
        # 0x3208         : WorkerPostWaitTestAlert (expect 0 / FALSE — non-sticky direct alert)
        # 0x3210         : WorkerPreSetTestAlert1  (expect 1 / TRUE)
        # 0x3218         : WorkerPreSetTestAlert2  (expect 0 / FALSE)
        # 0x3220         : WorkerDelay2Status      (expect STATUS_USER_APC = 0xC0)
        # 0x3228         : SpecialApcExecThread    (expect == WorkerEthreadPtr)
        # 0x3230         : UserApcBodyExecThread   (expect == WorkerEthreadPtr)
        data_init = bytearray(0x400)
        data_init[0x190:0x198] = (-50_000_000).to_bytes(8, "little", signed=True)
        data_init[0x198:0x1A0] = (-500_000).to_bytes(8, "little", signed=True)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x60)

            # Initialize events
            for ev_rva, ev_type in ((0x3000, 1), (0x3020, 0), (0x3040, 1), (0x3060, 1)):
                a.lea_reg_rva(RCX, ev_rva)
                a.mov_reg_imm64(RDX, ev_type)
                a.xor_reg_reg(R8)
                a.call_iat(iat["KeInitializeEvent"])

            # Spawn worker thread: PsCreateSystemThread(&Handle, 0x1FFFFF, NULL, NULL, NULL, worker_entry, NULL)
            a.lea_reg_rva(RCX, 0x3180)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_entry")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "main_epilog")

            # Resolve WorkerEthreadPtr via ObReferenceObjectByHandle(Handle, 0, NULL, 0, &WorkerEthreadPtr, NULL)
            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3188)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(2, "main_epilog")

            a.mov_rax_rva64(0x3188)
            a.mov_reg_reg(R12, RAX)  # R12 = WorkerEthread

            # Wait for ReadyEvent1, sleep 50ms so worker is inside 5s alertable KeWaitForSingleObject
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3198)
            a.call_iat(iat["KeDelayExecutionThread"])

            # Alert worker in UserMode (1) -> unblocks worker's alertable wait with STATUS_ALERTED (0x101)!
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["KeAlertThread"])

            # Wait for ReadyEvent2 (worker finished stage 1 and is ready for non-waiting KeAlertThread + stage 2)
            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Pre-set KernelMode alert on worker BEFORE signaling Step2GoEvent
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)  # KernelMode = 0
            a.call_iat(iat["KeAlertThread"])

            a.lea_reg_rva(RCX, 0x3060)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            # Wait for ReadyEvent2 again (worker is about to enter 5s alertable KeDelayExecutionThread(UserMode, TRUE))
            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3198)
            a.call_iat(iat["KeDelayExecutionThread"])

            # Queue cross-thread Special Kernel APC targeting WorkerEthread
            a.lea_reg_rva(RCX, 0x3080)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "xthread_spec_krn")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])

            # Queue cross-thread UserMode APC targeting WorkerEthread -> wakes Delay with STATUS_USER_APC (0xC0)!
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "xthread_user_krn")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "xthread_user_body")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_reg_imm64(RAX, 1)  # UserMode = 1
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_reg_imm64(RAX, 0xCAFE)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])

            # Join worker thread
            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.fail_if_nonzero_eax(3, "main_epilog")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # Verify all worker assertions!
            a.mov_rax_rva64(0x3200)
            a.cmp_eax_imm32(0x00000101)  # STATUS_ALERTED
            a.jz("chk1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("main_epilog")
            a.label("chk1_ok")

            a.mov_rax_rva64(0x3208)
            a.test_al_al()
            a.jz("chk2_ok")
            a.mov_reg_imm64(RAX, 0xC0000E22)
            a.jmp_label("main_epilog")
            a.label("chk2_ok")

            a.mov_rax_rva64(0x3210)
            a.cmp_eax_imm32(1)
            a.jz("chk3_ok")
            a.mov_reg_imm64(RAX, 0xC0000E23)
            a.jmp_label("main_epilog")
            a.label("chk3_ok")

            a.mov_rax_rva64(0x3218)
            a.test_al_al()
            a.jz("chk4_ok")
            a.mov_reg_imm64(RAX, 0xC0000E24)
            a.jmp_label("main_epilog")
            a.label("chk4_ok")

            a.mov_rax_rva64(0x3220)
            a.cmp_eax_imm32(0x000000C0)  # STATUS_USER_APC
            a.jz("chk5_ok")
            a.mov_reg_imm64(RAX, 0xC0000E25)
            a.jmp_label("main_epilog")
            a.label("chk5_ok")

            # Both cross-thread APC callbacks must have run on WorkerEthread (R12)!
            a.mov_rax_rva64(0x3228)
            a.cmp_rax_reg(R12)
            a.jz("chk6_ok")
            a.mov_reg_imm64(RAX, 0xC0000E26)
            a.jmp_label("main_epilog")
            a.label("chk6_ok")

            a.mov_rax_rva64(0x3230)
            a.cmp_rax_reg(R12)
            a.jz("chk7_ok")
            a.mov_reg_imm64(RAX, 0xC0000E27)
            a.jmp_label("main_epilog")
            a.label("chk7_ok")

            a.xor_reg_reg(RAX)
            a.label("main_epilog")
            a.add_rsp(0x60)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # Worker thread routine
            a.label("worker_entry")
            a.sub_rsp(0x48)

            # Signal ReadyEvent1 and enter alertable UserMode KeWaitForSingleObject(NeverEvent, 0, UserMode=1, TRUE, -5s)
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 1)  # WaitMode = UserMode
            a.mov_reg_imm64(R9, 1)  # Alertable = TRUE
            a.lea_reg_rva(RAX, 0x3190)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.mov_rva64_rax(0x3200)

            # Direct alert wake must not leave Alerted[UserMode] sticky
            a.mov_reg_imm64(RCX, 1)
            a.call_iat(iat["KeTestAlertThread"])
            a.emit(b"\x0F\xB6\xC0")  # movzx eax, al
            a.mov_rva64_rax(0x3208)

            # Signal ReadyEvent2 and wait non-alertably for Step2GoEvent
            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.lea_reg_rva(RCX, 0x3060)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # KeTestAlertThread(KernelMode=0) -> 1 then 0
            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeTestAlertThread"])
            a.emit(b"\x0F\xB6\xC0")
            a.mov_rva64_rax(0x3210)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["KeTestAlertThread"])
            a.emit(b"\x0F\xB6\xC0")
            a.mov_rva64_rax(0x3218)

            # Signal ReadyEvent2 and enter alertable UserMode KeDelayExecutionThread(UserMode=1, TRUE, -5s)
            a.lea_reg_rva(RCX, 0x3040)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_reg_imm64(RCX, 1)  # UserMode
            a.mov_reg_imm64(RDX, 1)  # Alertable = TRUE
            a.lea_reg_rva(R8, 0x3190)
            a.call_iat(iat["KeDelayExecutionThread"])
            a.mov_rva64_rax(0x3220)

            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x48)
            a.ret()

            a.label("xthread_spec_krn")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_rva64_rax(0x3228)
            a.add_rsp(0x28)
            a.ret()

            a.label("xthread_user_krn")
            a.ret()

            a.label("xthread_user_body")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentThread"])
            a.mov_rva64_rax(0x3230)
            a.add_rsp(0x28)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertLess(summary["elapsed_seconds"], 4.5, "Alertable waits did not wake promptly on alert/APC")

    def test_queued_apc_rundown_on_worker_exit_and_post_exit_rejection(self) -> None:
        """Verify pending masked APCs invoke RundownRoutine on thread exit and terminated threads reject new KeInsertQueueApc calls."""
        imports = [
            "KeInitializeEvent",
            "KeSetEvent",
            "KeWaitForSingleObject",
            "KeEnterGuardedRegion",
            "KeInitializeApc",
            "KeInsertQueueApc",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwWaitForSingleObject",
            "ZwClose",
        ]

        # .data layout:
        # 0x3000..0x301F : WorkerMaskedEvent
        # 0x3020..0x303F : ExitNowEvent
        # 0x3080..0x30DF : PendingApc
        # 0x3100..0x315F : PostExitApc
        # 0x3180         : ThreadHandle
        # 0x3188         : WorkerEthread
        # 0x3200         : KernelRoutineHits (must remain 0)
        # 0x3208         : RundownHits       (must become 1)
        # 0x3210         : RundownApcArg     (must equal &PendingApc)
        data_init = bytearray(0x400)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x58)

            for ev_rva in (0x3000, 0x3020):
                a.lea_reg_rva(RCX, ev_rva)
                a.mov_reg_imm64(RDX, 1)
                a.xor_reg_reg(R8)
                a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, 0x3180)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "rundown_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "rd_epilog")

            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3188)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(2, "rd_epilog")
            a.mov_rax_rva64(0x3188)
            a.mov_reg_reg(R12, RAX)

            # Wait until worker has entered KeEnterGuardedRegion()
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            # Queue APC with RundownRoutine to masked worker
            a.lea_reg_rva(RCX, 0x3080)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "never_krn_routine")
            a.lea_reg_label(RAX, "apc_rundown_routine")
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3080)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jnz("queued_for_rundown")
            a.mov_reg_imm64(RAX, 0xC0000E31)
            a.jmp_label("rd_epilog")
            a.label("queued_for_rundown")

            # Let worker exit while APC is still masked
            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])
            a.fail_if_nonzero_eax(3, "rd_epilog")

            # KernelRoutine must NOT have run; RundownRoutine MUST have run once with RCX == &PendingApc!
            a.mov_rax_rva64(0x3200)
            a.test_rax_rax()
            a.jz("krn_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000E32)
            a.jmp_label("rd_epilog")
            a.label("krn_zero_ok")

            a.mov_rax_rva64(0x3208)
            a.cmp_eax_imm32(1)
            a.jz("rundown_one_ok")
            a.mov_reg_imm64(RAX, 0xC0000E33)
            a.jmp_label("rd_epilog")
            a.label("rundown_one_ok")

            a.lea_reg_rva(R13, 0x3080)
            a.mov_rax_rva64(0x3210)
            a.cmp_rax_reg(R13)
            a.jz("rundown_arg_ok")
            a.mov_reg_imm64(RAX, 0xC0000E34)
            a.jmp_label("rd_epilog")
            a.label("rundown_arg_ok")

            # Post-exit KeInsertQueueApc targeting terminated WorkerEthread MUST return FALSE!
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_reg(RDX, R12)
            a.xor_reg_reg(R8)
            a.lea_reg_label(R9, "never_krn_routine")
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeInitializeApc"])

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeInsertQueueApc"])
            a.test_al_al()
            a.jz("post_exit_rejected_ok")
            a.mov_reg_imm64(RAX, 0xC0000E35)
            a.jmp_label("rd_epilog")
            a.label("post_exit_rejected_ok")

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["ObfDereferenceObject"])
            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            a.label("rd_epilog")
            a.add_rsp(0x58)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.ret()

            a.label("rundown_worker")
            a.sub_rsp(0x38)
            a.call_iat(iat["KeEnterGuardedRegion"])
            a.lea_reg_rva(RCX, 0x3000)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeSetEvent"])

            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeWaitForSingleObject"])

            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x38)
            a.ret()

            a.label("never_krn_routine")
            a.mov_rax_rva64(0x3200)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3200)
            a.ret()

            a.label("apc_rundown_routine")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3210)
            a.mov_rax_rva64(0x3208)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3208)
            a.ret()

            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertTrue(summary["driver_entry_completed"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
