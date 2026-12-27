#!/usr/bin/env python3
"""Adversarial unit tests for zero-arg KeGetCurrentProcessorNumber, Win10/11 0x800+Cpu DPC routing,
virtual-clock timer invariants, KeSetCoalescableTimer, KeWaitForMultipleObjects timer clock advance,
abandoned _KMUTANT, SEH sync exceptions (0xC0000046 / 0xC0000047), and _ERESOURCE ULONG counts."""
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
class TestKevlarDpcAndMutantSync(KevlarTestBase):
    def test_zero_arg_processor_number_win10_dpc_routing_and_virtual_timer_invariants(self) -> None:
        imports = [
            "KeInitializeDpc",
            "KeSetTargetProcessorDpcEx",
            "KeInsertQueueDpc",
            "KeFlushQueuedDpcs",
            "KeGetCurrentProcessorNumber",
            "KeInitializeTimerEx",
            "KeSetTimerEx",
            "KeSetCoalescableTimer",
            "KeReadStateTimer",
            "KeInitializeEvent",
            "KeWaitForMultipleObjects",
            "KeDelayExecutionThread",
            "KeQueryInterruptTime",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x58)

            # 1) Initialize KDPC #1 at 0x3100 and target CPU 6 via KeSetTargetProcessorDpcEx
            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_label(RDX, "dpc_cpu6")
            a.mov_reg_imm64(R8, 0x6666)
            a.call_iat(iat["KeInitializeDpc"])

            a.mov_reg_imm64(RAX, 0x00060000)
            a.mov_rva64_rax(0x3010)
            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3010)
            a.call_iat(iat["KeSetTargetProcessorDpcEx"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x0F\xB7\x41\x02")  # movzx eax, word ptr [rcx+2]
            a.cmp_eax_imm32(0x806)
            a.jz("dpc_num_806_ok")
            a.mov_reg_imm64(RAX, 0xC0000B01)
            a.jmp_label("epilog")
            a.label("dpc_num_806_ok")

            # 2) Zero-arg KeGetCurrentProcessorNumber() with live KDPC* in RCX must NOT overwrite [RCX]!
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeGetCurrentProcessorNumber"])
            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x8B\x01")
            a.cmp_eax_imm32(0x08060113)
            a.jz("zero_arg_no_corrupt_ok")
            a.mov_reg_imm64(RAX, 0xC0000B02)
            a.jmp_label("epilog")
            a.label("zero_arg_no_corrupt_ok")

            # 3) KDPC #2 at 0x3180 with raw Win10/11 Number = 0x801 (must run on CPU 1, NOT CPU 5!)
            a.lea_reg_rva(RCX, 0x3180)
            a.lea_reg_label(RDX, "dpc_cpu1")
            a.mov_reg_imm64(R8, 0x1111)
            a.call_iat(iat["KeInitializeDpc"])
            a.lea_reg_rva(RCX, 0x3180)
            a.emit(b"\x66\xC7\x41\x02\x01\x08")

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInsertQueueDpc"])

            a.lea_reg_rva(RCX, 0x3180)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInsertQueueDpc"])

            a.call_iat(iat["KeFlushQueuedDpcs"])

            a.mov_rax_rva64(0x3020)
            a.cmp_eax_imm32(6)
            a.jz("dpc6_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000B03)
            a.jmp_label("epilog")
            a.label("dpc6_cpu_ok")

            a.mov_rax_rva64(0x3028)
            a.cmp_eax_imm32(0x08060113)
            a.jz("dpc6_hdr_ok")
            a.mov_reg_imm64(RAX, 0xC0000B04)
            a.jmp_label("epilog")
            a.label("dpc6_hdr_ok")

            a.mov_rax_rva64(0x3030)
            a.cmp_eax_imm32(1)
            a.jz("dpc1_cpu_ok")
            a.mov_reg_imm64(RAX, 0xC0000B05)
            a.jmp_label("epilog")
            a.label("dpc1_cpu_ok")

            # 4) 6.0s (-60,000,000) timer via KeSetCoalescableTimer must NOT fire early
            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeTimerEx"])

            a.lea_reg_rva(RCX, 0x3280)
            a.lea_reg_label(RDX, "long_timer_dpc")
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeDpc"])

            a.call_iat(iat["KeQueryInterruptTime"])
            a.mov_reg_reg(R14, RAX)

            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, (-60_000_000) & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 50)
            a.lea_reg_rva(RAX, 0x3280)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeSetCoalescableTimer"])

            a.mov_reg_imm64(RAX, (-200_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3018)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3018)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["KeReadStateTimer"])
            a.test_al_al()
            a.jz("long_timer_not_early")
            a.mov_reg_imm64(RAX, 0xC0000B06)
            a.jmp_label("epilog")
            a.label("long_timer_not_early")

            # 5) Relative DPC-less timer (40 ms): KeReadStateTimer returns TRUE once virtual clock advances 60 ms
            a.lea_reg_rva(RCX, 0x3300)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeTimerEx"])
            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, (-400_000) & 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeSetTimerEx"])

            a.mov_reg_imm64(RAX, (-600_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3018)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3018)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["KeReadStateTimer"])
            a.test_al_al()
            a.jnz("rel_readstate_ok")
            a.mov_reg_imm64(RAX, 0xC0000B07)
            a.jmp_label("epilog")
            a.label("rel_readstate_ok")

            # 6) Periodic SynchronizationTimer waited via KeWaitForMultipleObjects (auto-resets & stays FALSE mid-period!)
            a.lea_reg_rva(RCX, 0x3380)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeEvent"])

            a.lea_reg_rva(RCX, 0x3400)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["KeInitializeTimerEx"])
            a.lea_reg_rva(RCX, 0x3400)
            a.mov_reg_imm64(RDX, (-20_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_imm64(R8, 500)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeSetTimerEx"])

            a.lea_reg_rva(RAX, 0x3380)
            a.mov_rva64_rax(0x3480)
            a.lea_reg_rva(RAX, 0x3400)
            a.mov_rva64_rax(0x3488)
            a.mov_reg_imm64(RCX, 2)
            a.lea_reg_rva(RDX, 0x3480)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["KeWaitForMultipleObjects"])
            a.cmp_eax_imm32(1)
            a.jz("multiwait_timer_ok")
            a.mov_reg_imm64(RAX, 0xC0000B08)
            a.jmp_label("epilog")
            a.label("multiwait_timer_ok")

            a.mov_reg_imm64(RAX, (-50_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3018)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3018)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.lea_reg_rva(RCX, 0x3400)
            a.call_iat(iat["KeReadStateTimer"])
            a.test_al_al()
            a.jz("periodic_midperiod_false_ok")
            a.mov_reg_imm64(RAX, 0xC0000B09)
            a.jmp_label("epilog")
            a.label("periodic_midperiod_false_ok")

            a.mov_rax_rva64(0x3040)
            a.test_rax_rax()
            a.jz("long_still_pending_ok")
            a.mov_reg_imm64(RAX, 0xC0000B0A)
            a.jmp_label("epilog")
            a.label("long_still_pending_ok")

            # 7) Advance virtual clock by 6.2s -> 6.0s timer DPC fires with DeltaInt >= 60,000,000!
            a.mov_reg_imm64(RAX, (-62_000_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3018)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3018)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.mov_rax_rva64(0x3040)
            a.fail_if_zero(2, "epilog")
            a.emit(b"\x4C\x29\xF0")
            a.mov_reg_imm64(RCX, 60_000_000)
            a.cmp_rax_reg(RCX)
            a.jae("long_deadline_delta_ok")
            a.mov_reg_imm64(RAX, 0xC0000B0B)
            a.jmp_label("epilog")
            a.label("long_deadline_delta_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            a.label("dpc_cpu6")
            a.push_reg(RBX)
            a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            a.call_iat(iat["KeGetCurrentProcessorNumber"])
            a.mov_rva64_rax(0x3020)
            a.mov_reg_reg(RCX, RBX)
            a.emit(b"\x8B\x01")
            a.mov_rva64_rax(0x3028)
            a.add_rsp(0x20)
            a.pop_reg(RBX)
            a.ret()

            a.label("dpc_cpu1")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeGetCurrentProcessorNumber"])
            a.mov_rva64_rax(0x3030)
            a.add_rsp(0x28)
            a.ret()

            a.label("long_timer_dpc")
            a.sub_rsp(0x28)
            a.call_iat(iat["KeQueryInterruptTime"])
            a.mov_rva64_rax(0x3040)
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "8"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 0, json.dumps(summary, indent=2))

    def test_abandoned_kmutant_seh_sync_exceptions_and_eresource_ulong_count(self) -> None:
        imports = [
            "__C_specific_handler",
            "KeInitializeMutant",
            "KeReleaseMutex",
            "KeReadStateMutex",
            "KeInitializeSemaphore",
            "KeReleaseSemaphore",
            "KeReadStateSemaphore",
            "KeWaitForSingleObject",
            "KeGetCurrentThread",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "ZwClose",
            "ExInitializeResourceLite",
            "ExAcquireResourceSharedLite",
            "ExIsResourceAcquiredSharedLite",
            "ExReleaseResourceLite",
            "ExDeleteResourceLite",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.label("prolog_end")

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeMutant"])

            a.lea_reg_rva(RCX, 0x3010)
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R8)
            a.lea_reg_label(RAX, "abandon_worker")
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, R8)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(1, "epilog")

            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, R8)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(2, "epilog")

            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObfDereferenceObject"])

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReadStateMutex"])
            a.cmp_eax_imm32(1)
            a.jz("prewait_abandoned_sig_ok")
            a.mov_reg_imm64(RAX, 0xC0000B20)
            a.jmp_label("epilog")
            a.label("prewait_abandoned_sig_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x0F\xB6\x41\x30")
            a.cmp_eax_imm32(1)
            a.jz("prewait_abandoned_flag_ok")
            a.mov_reg_imm64(RAX, 0xC0000B21)
            a.jmp_label("epilog")
            a.label("prewait_abandoned_flag_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["KeWaitForSingleObject"])
            a.cmp_eax_imm32(0x00000080)
            a.jz("wait_abandoned_status_ok")
            a.mov_reg_imm64(RAX, 0xC0000B22)
            a.jmp_label("epilog")
            a.label("wait_abandoned_status_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReadStateMutex"])
            a.test_rax_rax()
            a.jz("postwait_sig_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000B23)
            a.jmp_label("epilog")
            a.label("postwait_sig_zero_ok")

            a.call_iat(iat["KeGetCurrentThread"])
            a.lea_reg_rva(RCX, 0x3100)
            a.emit(b"\x48\x3B\x41\x28")
            a.jz("postwait_owner_ok")
            a.mov_reg_imm64(RAX, 0xC0000B24)
            a.jmp_label("epilog")
            a.label("postwait_owner_ok")

            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeReleaseMutex"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["KeReadStateMutex"])
            a.cmp_eax_imm32(1)
            a.jz("single_release_ok")
            a.mov_reg_imm64(RAX, 0xC0000B25)
            a.jmp_label("epilog")
            a.label("single_release_ok")

            a.label("try_not_owned_begin")
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeReleaseMutex"])
            a.mov_reg_imm64(RAX, 0xC0000B26)
            a.jmp_label("epilog")
            a.label("try_not_owned_end")

            a.label("except_not_owned")
            a.cmp_eax_imm32(0xC0000046)
            a.jz("caught_not_owned_ok")
            a.mov_reg_imm64(RAX, 0xC0000B27)
            a.jmp_label("epilog")
            a.label("caught_not_owned_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.mov_reg_imm64(RDX, 1)
            a.mov_reg_imm64(R8, 2)
            a.call_iat(iat["KeInitializeSemaphore"])

            a.label("try_sem_limit_begin")
            a.lea_reg_rva(RCX, 0x3200)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 2)
            a.xor_reg_reg(R9)
            a.call_iat(iat["KeReleaseSemaphore"])
            a.mov_reg_imm64(RAX, 0xC0000B28)
            a.jmp_label("epilog")
            a.label("try_sem_limit_end")

            a.label("except_sem_limit")
            a.cmp_eax_imm32(0xC0000047)
            a.jz("caught_sem_limit_ok")
            a.mov_reg_imm64(RAX, 0xC0000B29)
            a.jmp_label("epilog")
            a.label("caught_sem_limit_ok")

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["KeReadStateSemaphore"])
            a.cmp_eax_imm32(1)
            a.jz("sem_state_preserved_ok")
            a.mov_reg_imm64(RAX, 0xC0000B2A)
            a.jmp_label("epilog")
            a.label("sem_state_preserved_ok")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExInitializeResourceLite"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_reg_imm64(R12, 260)
            a.label("acq_shared_260_loop")
            a.lea_reg_rva(RCX, 0x3300)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["ExAcquireResourceSharedLite"])
            a.emit(b"\x49\xFF\xCC")
            a.jnz("acq_shared_260_loop")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExIsResourceAcquiredSharedLite"])
            a.cmp_eax_imm32(260)
            a.jz("eres_ulong_260_ok")
            a.mov_reg_imm64(RAX, 0xC0000B2B)
            a.jmp_label("epilog")
            a.label("eres_ulong_260_ok")

            a.mov_reg_imm64(R12, 260)
            a.label("rel_shared_260_loop")
            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExReleaseResourceLite"])
            a.emit(b"\x49\xFF\xCC")
            a.jnz("rel_shared_260_loop")

            a.lea_reg_rva(RCX, 0x3300)
            a.call_iat(iat["ExDeleteResourceLite"])

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("fn_end")

            a.label("abandon_worker")
            a.sub_rsp(0x38)
            for _ in range(2):
                a.lea_reg_rva(RCX, 0x3100)
                a.xor_reg_reg(RDX)
                a.xor_reg_reg(R8)
                a.xor_reg_reg(R9)
                a.mov_rsp_off_reg(0x20, R9)
                a.call_iat(iat["KeWaitForSingleObject"])
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            codes = [(prolog_size, 0xB2), (9, 0xF0), (7, 0xE0), (5, 0xD0), (3, 0xC0), (1, 0x30)]
            hdr = bytearray([0x09, prolog_size, len(codes), 0x00])
            for off, op in codes:
                hdr.extend([off, op])
            tail = bytearray(4 + 4 + 32)
            struct.pack_into("<II", tail, 0, iat["__C_specific_handler"], 2)
            struct.pack_into("<IIII", tail, 8, a.labels["try_not_owned_begin"], a.labels["try_not_owned_end"], 1, a.labels["except_not_owned"])
            struct.pack_into("<IIII", tail, 24, a.labels["try_sem_limit_begin"], a.labels["try_sem_limit_end"], 1, a.labels["except_sem_limit"])
            return bytes(hdr) + bytes(tail), [(a.labels["fn_begin"], a.labels["fn_end"], unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 2, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
