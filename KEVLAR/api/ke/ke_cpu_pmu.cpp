#include "include/common.h"
#include "api/ke/ke_cpu_pmu.h"
#include "api/ke/ke_event.h"
#include "api/ke/ke_timer.h"
#include "api/ke/ke_sync.h"
#include "api/ke/ke_misc.h"
#include "api/ps/ps_process.h"
#include "core/exec/timing_spoof.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

namespace {

// Leaf mutex: never held across guest calls, pool ops, or guest memory I/O.
std::mutex gPmuMu;
std::vector<uint8_t> gHwCounterConfig;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

BOOLEAN h_ExIsProcessorFeaturePresent(ULONG ProcessorFeature) {
    // Report standard x64 baseline CPU features accurately without leaking host-specific exotic flags.
    switch (ProcessorFeature) {
    case 0:  // PF_FLOATING_POINT_PRECISION_ERRATA
        return FALSE;
    case 3:  // PF_COMPARE_EXCHANGE_DOUBLE
    case 6:  // PF_MMX_INSTRUCTIONS_AVAILABLE
    case 10: // PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE)
    case 12: // PF_NX_ENABLED
    case 13: // PF_SSE3_INSTRUCTIONS_AVAILABLE
    case 14: // PF_COMPARE_EXCHANGE128
    case 15: // PF_COMPARE64_EXCHANGE128
    case 16: // PF_CHANNELS_ENABLED
    case 17: // PF_XSAVE_ENABLED
    case 20: // PF_SECOND_LEVEL_ADDRESS_TRANSLATION
    case 23: // PF_FASTFAIL_AVAILABLE
    case 28: // PF_RDTSCP_INSTRUCTION_AVAILABLE
    case 36: // PF_SSSE3_INSTRUCTIONS_AVAILABLE
    case 37: // PF_SSE4_1_INSTRUCTIONS_AVAILABLE
    case 38: // PF_SSE4_2_INSTRUCTIONS_AVAILABLE
    case 41: // PF_MONITORX_INSTRUCTION_AVAILABLE
        return TRUE;
    default:
        return FALSE;
    }
}

uint64_t h_RtlGetEnabledExtendedFeatures(uint64_t FeatureMask) {
    // Matches XCR0 = 0x3 (x87 + SSE) configured in InstructionEmulator / CPUID(0xD,0).
    return FeatureMask & 0x3ULL;
}

NTSTATUS h_KeSaveExtendedProcessorState(uint64_t Mask, PVOID XStateSave) {
    if (!XStateSave) return STATUS_INVALID_PARAMETER;
    if ((Mask & ~0x3ULL) != 0ULL) return STATUS_NOT_SUPPORTED;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    uint8_t Buf[0x40] = {};
    const uint64_t Magic = 0x5853544154453031ULL;
    memcpy(Buf + 0x00, &Magic, 8);
    memcpy(Buf + 0x08, &Mask, 8);
    uint32_t MxCsr = 0x1F80u;
    uc_reg_read(Uc, UC_X86_REG_MXCSR, &MxCsr);
    memcpy(Buf + 0x10, &MxCsr, 4);
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)XStateSave, Buf, sizeof(Buf)))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

NTSTATUS h_KeRestoreExtendedProcessorState(PVOID XStateSave) {
    if (!XStateSave) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    uint8_t Buf[0x40] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)XStateSave, Buf, sizeof(Buf)))
        return STATUS_INVALID_PARAMETER;
    uint32_t MxCsr = 0x1F80u;
    memcpy(&MxCsr, Buf + 0x10, 4);
    uc_reg_write(Uc, UC_X86_REG_MXCSR, &MxCsr);
    return STATUS_SUCCESS;
}

NTSTATUS h_KeQueryHardwareCounterConfiguration(PVOID Buffer, ULONG MaximumCount, PULONG ReturnedCount) {
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;
    std::vector<uint8_t> Copy;
    {
        std::lock_guard<std::mutex> G(gPmuMu);
        Copy = gHwCounterConfig;
    }
    const ULONG StoredCount = (ULONG)(Copy.size() / 0x10u);
    if (ReturnedCount) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnedCount, &StoredCount, sizeof(StoredCount));
    }
    if (MaximumCount < StoredCount) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (StoredCount > 0) {
        if (!Buffer) return STATUS_INVALID_PARAMETER;
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, Copy.data(), (size_t)StoredCount * 0x10u))
            return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_KeSetHardwareCounterConfiguration(PVOID Buffer, ULONG Count) {
    if (Count > 64u) return STATUS_INVALID_PARAMETER;
    if (Count == 0) {
        std::lock_guard<std::mutex> G(gPmuMu);
        gHwCounterConfig.clear();
        return STATUS_SUCCESS;
    }
    if (!Buffer) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;
    std::vector<uint8_t> Local((size_t)Count * 0x10u, 0u);
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buffer, Local.data(), Local.size()))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gPmuMu);
    gHwCounterConfig = std::move(Local);
    return STATUS_SUCCESS;
}

uint64_t h_KeQueryTotalCycleTimeThread(PVOID Thread, PULONG64 CycleTime) {
    (void)Thread;
    uint64_t Tsc = GetVirtualTscBase();
    if (CycleTime) {
        if (uc_engine* Uc = CurrentUc())
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)CycleTime, &Tsc, sizeof(Tsc));
    }
    return Tsc;
}

uint64_t h_PsQueryTotalCycleTimeProcess(PVOID Process, PULONG64 CycleTime) {
    (void)Process;
    uint64_t Tsc = GetVirtualTscBase();
    if (CycleTime) {
        if (uc_engine* Uc = CurrentUc())
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)CycleTime, &Tsc, sizeof(Tsc));
    }
    return Tsc;
}

LONG h_KeQueryPriorityThread(PVOID Thread) {
    if (!Thread) return 8;
    if (auto* HostThr = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Thread)) {
        // KTHREAD.Priority offset varies across builds; keep valid default range [0..31].
        signed char Prio = (signed char)HostThr[0xC3];
        if (Prio >= 0 && Prio <= 31) return (LONG)Prio;
    }
    return 8;
}

ULONG h_KeQueryRuntimeThread(PVOID Thread, PULONG UserTime) {
    (void)Thread;
    if (UserTime) {
        ULONG Zero = 0;
        if (uc_engine* Uc = CurrentUc())
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)UserTime, &Zero, sizeof(Zero));
    }
    return 10;
}

USHORT h_KeGetCurrentNodeNumber() {
    return 0;
}

ULONG h_KeQueryNodeMaximumProcessorCount(USHORT NodeNumber) {
    return (NodeNumber == 0) ? (ULONG)KevlarGlobal::GetVirtualProcessorCount() : 0u;
}

void h_KeInitializeThreadedDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext) {
    h_KeInitializeDpc(Dpc, DeferredRoutine, DeferredContext);
}

LONG h_KePulseEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait) {
    LONG Prev = h_KeSetEvent(Event, Increment, Wait);
    h_KeResetEvent(Event);
    return Prev;
}

void h_KeReleaseInStackQueuedSpinLockForDpc(PVOID LockHandle) {
    h_KeReleaseInStackQueuedSpinLockFromDpcLevel(LockHandle);
}

void h_KeReleaseInterruptSpinLock(PVOID Interrupt, UCHAR OldIrql) {
    (void)Interrupt;
    uc_engine* Uc = CurrentUc();
    if (Uc) UnicornEmu::SetEngineIrql(Uc, OldIrql & 0xFu);
}

void h_KeReleaseSpinLockForDpc(PKSPIN_LOCK SpinLock, UCHAR OldIrql) {
    h_KeReleaseSpinLockFromDpcLevel(SpinLock);
    uc_engine* Uc = CurrentUc();
    if (Uc) UnicornEmu::SetEngineIrql(Uc, OldIrql & 0xFu);
}

PVOID h_PsGetCurrentThreadTeb() {
    uint64_t CurThrUc = UnicornThread::GetCurrentEthreadUc();
    if (!CurThrUc) return nullptr;
    return h_PsGetThreadTeb((_ETHREAD*)CurThrUc);
}

} // namespace

namespace KeCpuPmu {

void RegisterExports() {
    Provider::AddFuncImpl("ExIsProcessorFeaturePresent", h_ExIsProcessorFeaturePresent);
    Provider::AddFuncImpl("RtlGetEnabledExtendedFeatures", h_RtlGetEnabledExtendedFeatures);
    Provider::AddFuncImpl("KeSaveExtendedProcessorState", h_KeSaveExtendedProcessorState);
    Provider::AddFuncImpl("KeRestoreExtendedProcessorState", h_KeRestoreExtendedProcessorState);
    Provider::AddFuncImpl("KeQueryHardwareCounterConfiguration", h_KeQueryHardwareCounterConfiguration);
    Provider::AddFuncImpl("KeSetHardwareCounterConfiguration", h_KeSetHardwareCounterConfiguration);
    Provider::AddFuncImpl("KeQueryTotalCycleTimeThread", h_KeQueryTotalCycleTimeThread);
    Provider::AddFuncImpl("PsQueryTotalCycleTimeProcess", h_PsQueryTotalCycleTimeProcess);
    Provider::AddFuncImpl("KeQueryPriorityThread", h_KeQueryPriorityThread);
    Provider::AddFuncImpl("KeQueryRuntimeThread", h_KeQueryRuntimeThread);
    Provider::AddFuncImpl("KeGetCurrentNodeNumber", h_KeGetCurrentNodeNumber);
    Provider::AddFuncImpl("KeQueryNodeMaximumProcessorCount", h_KeQueryNodeMaximumProcessorCount);
    Provider::AddFuncImpl("KeInitializeThreadedDpc", h_KeInitializeThreadedDpc);
    Provider::AddFuncImpl("KePulseEvent", h_KePulseEvent);
    Provider::AddFuncImpl("KeReleaseInStackQueuedSpinLockForDpc", h_KeReleaseInStackQueuedSpinLockForDpc);
    Provider::AddFuncImpl("KeReleaseInterruptSpinLock", h_KeReleaseInterruptSpinLock);
    Provider::AddFuncImpl("KeReleaseSpinLockForDpc", h_KeReleaseSpinLockForDpc);
    Provider::AddFuncImpl("PsGetCurrentThreadTeb", h_PsGetCurrentThreadTeb);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gPmuMu);
    gHwCounterConfig.clear();
}

} // namespace KeCpuPmu
