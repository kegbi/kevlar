#include "include/common.h"
#include "ke_misc.h"
#include "ke_timer.h"
#include "api/nt/nt_memory.h"
#include "api/ex/ex_misc.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/guest_page_tables.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include "core/debug/gdb_stub.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <ostream>
#include <thread>
#include <malloc.h>


_ETHREAD* h_KeGetCurrentThread() { return (_ETHREAD*)UnicornThread::GetCurrentEthreadUc(); }

uint64_t h_KeAreAllApcsDisabled() {
    uint64_t Irql = h_KeGetCurrentIrql();
    auto* Eth = UnicornThread::GetCurrentEthread();
    return ((Eth && Eth->Tcb.SpecialApcDisable != 0) || Irql >= 1) ? 1ULL : 0ULL;
}

uint64_t h_KeAreApcsDisabled() {
    uint64_t Irql = h_KeGetCurrentIrql();
    auto* Eth = UnicornThread::GetCurrentEthread();
    return ((Eth && Eth->Tcb.CombinedApcDisable != 0) || Irql >= 1) ? 1ULL : 0ULL;
}

ULONG h_KeQueryTimeIncrement() {
    return 156250; //machine with no hv
}

NTSTATUS h_KeDelayExecutionThread(char WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval) {
    const uint8_t Mode = ((uint8_t)WaitMode & 1u);
    KeScopedThreadWait ScopedWait(Mode, Alertable);
    NTSTATUS BreakStatus = STATUS_SUCCESS;
    if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
        return BreakStatus;

    if (!Interval) return STATUS_SUCCESS;
    auto HostInterval = UcPtr(Interval);
    if (!HostInterval) return STATUS_INVALID_PARAMETER;

    LONGLONG Val = HostInterval->QuadPart;
    int64_t Delay100Ns = 0;
    if (Val < 0) {
        Delay100Ns = (Val == LLONG_MIN) ? 600000000LL : (-Val);
    } else if (Val > 0) {
        int64_t NowSys = GetVirtualSystemTime100Ns();
        Delay100Ns = (Val > NowSys) ? (Val - NowSys) : 0;
    }

    if (Delay100Ns <= 0) {
        Sleep(0);
        if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
            return BreakStatus;
        return STATUS_SUCCESS;
    }

    // Cap real host wall-clock sleep while still advancing virtual clock by the requested interval
    int64_t CappedVirtual100Ns = (Delay100Ns > 600000000LL) ? 600000000LL : Delay100Ns;
    uint64_t HostSleepMs64 = (uint64_t)(CappedVirtual100Ns / 10000LL);
    if (HostSleepMs64 == 0 && CappedVirtual100Ns > 0) {
        HostSleepMs64 = 1ULL;
    }
    if (HostSleepMs64 > 250ULL && KevlarGlobal::BatchMode) {
        HostSleepMs64 = Alertable ? 150ULL : 50ULL;
    } else if (HostSleepMs64 > 2000ULL) {
        HostSleepMs64 = 2000ULL;
    }

    HANDLE ApcWakeEv = KeGetCurrentThreadApcWakeEvent();
    auto* CurCtx = UnicornThread::GetCurrent();
    const DWORD TotalHostMs = (DWORD)HostSleepMs64;
    DWORD RemMs = TotalHostMs;
    int64_t RemainingVirt100Ns = CappedVirtual100Ns;
    while (RemMs > 0) {
        if (KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire))) {
            if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
            return STATUS_SUCCESS;
        }
        if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
            return BreakStatus;
        if (GdbStub::IsPaused()) {
            Sleep(10);
            continue;
        }
        DWORD Step = (RemMs > 25) ? 25 : RemMs;
        const bool WasPaused = GdbStub::IsPaused();
        const int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc, PostQpc;
        QueryPerformanceCounter(&PreQpc);
        DWORD WaitRes = ApcWakeEv ? WaitForSingleObject(ApcWakeEv, Step) : WAIT_TIMEOUT;
        if (!ApcWakeEv) Sleep(Step);
        QueryPerformanceCounter(&PostQpc);
        const int64_t PostPause = GetTotalHostPauseQpcTicks();

        if (WaitRes == WAIT_OBJECT_0) {
            if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause && UnicornEmu::QpcFrequency > 0 && PostQpc.QuadPart > PreQpc.QuadPart) {
                DWORD ElapsedMs = (DWORD)(((PostQpc.QuadPart - PreQpc.QuadPart) * 1000LL) / UnicornEmu::QpcFrequency);
                if (ElapsedMs > Step) ElapsedMs = Step;
                if (ElapsedMs > 0) {
                    RemMs -= ElapsedMs;
                    int64_t VirtAdv = (TotalHostMs > 0) ? (CappedVirtual100Ns * (int64_t)ElapsedMs) / (int64_t)TotalHostMs : 0;
                    if (VirtAdv > RemainingVirt100Ns) VirtAdv = RemainingVirt100Ns;
                    if (VirtAdv > 0) {
                        AdvanceVirtualSleep100Ns(VirtAdv);
                        RemainingVirt100Ns -= VirtAdv;
                    }
                }
            }
            if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
                return BreakStatus;
            continue;
        }

        if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause) {
            RemMs -= Step;
            int64_t VirtStep = (RemMs == 0)
                ? RemainingVirt100Ns
                : (TotalHostMs > 0 ? (CappedVirtual100Ns * (int64_t)Step) / (int64_t)TotalHostMs : RemainingVirt100Ns);
            if (VirtStep > RemainingVirt100Ns) VirtStep = RemainingVirt100Ns;
            if (VirtStep > 0) {
                AdvanceVirtualSleep100Ns(VirtStep);
                RemainingVirt100Ns -= VirtStep;
            }
        }
    }

    if (RemainingVirt100Ns > 0) {
        AdvanceVirtualSleep100Ns(RemainingVirt100Ns);
    }
    KeDrainDueTimersOnClockAdvance();
    if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
        return BreakStatus;
    return STATUS_SUCCESS;
}


uint64_t h_KeGetCurrentIrql() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    return UnicornEmu::GetEngineIrql(Uc);
}

uint64_t h_KfRaiseIrql(UCHAR NewIrql) {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t OldIrql = UnicornEmu::GetEngineIrql(Uc);
    UnicornEmu::SetEngineIrql(Uc, NewIrql);
    return OldIrql;
}

uint64_t h_KeRaiseIrqlToDpcLevel() {
    return h_KfRaiseIrql(2);
}

void h_KeLowerIrql(UCHAR NewIrql) {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    UnicornEmu::SetEngineIrql(Uc, NewIrql);
    if ((NewIrql & 0xFu) == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
}

void h_KfLowerIrql(UCHAR NewIrql) {
    h_KeLowerIrql(NewIrql);
}

LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency) {
    LARGE_INTEGER Result;
    Result.QuadPart = GetVirtualQpcCounter();

    if (PerformanceFrequency) {
        if (auto HostFreq = UcPtr(PerformanceFrequency)) {
            HostFreq->QuadPart = GetVirtualQpcHz();
        }
    }
    return Result;
}

void h_KeStackAttachProcess(void* Process, void* ApcState) {
    uint64_t PrevProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t TargetProcUc = Process ? (uint64_t)Process : PrevProcUc;
    if (ApcState) {
        auto HostApcState = (_KAPC_STATE*)UcPtr(ApcState);
        if (HostApcState) {
            auto* CurEth = UnicornThread::GetCurrentEthread();
            memcpy(HostApcState, CurEth ? &CurEth->Tcb.ApcState : &FakeKernelThread.Tcb.ApcState, sizeof(_KAPC_STATE));
            HostApcState->Process = (_KPROCESS*)PrevProcUc;
        }
    }
    ProcessVmManager::SwitchAddressSpace(PrevProcUc, TargetProcUc);
    Logger::Log("{CYN}\tKeStackAttachProcess: prev=%llx target=%llx{RESET}\n", PrevProcUc, TargetProcUc);
}

void h_KeUnstackDetachProcess(void* ApcState) {
    uint64_t PrevProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t RestoreProcUc = EPROCESS_BASE_UC;
    if (ApcState) {
        auto HostApcState = (_KAPC_STATE*)UcPtr(ApcState);
        if (HostApcState && HostApcState->Process) {
            RestoreProcUc = (uint64_t)HostApcState->Process;
        }
    }
    ProcessVmManager::SwitchAddressSpace(PrevProcUc, RestoreProcUc);
    Logger::Log("{CYN}\tKeUnstackDetachProcess: prev=%llx restored=%llx{RESET}\n", PrevProcUc, RestoreProcUc);
}

uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber) {
    uint64_t Count = (GroupNumber == 0 || GroupNumber == 0xFFFFu) ? KevlarGlobal::GetVirtualProcessorCount() : 0;
    Logger::Log("{CYN}\tKeQueryActiveProcessorCountEx: group=%u returning %llu{RESET}\n", GroupNumber, Count);
    return Count;
}

void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime) {
    auto HostTime = UcPtr(CurrentTime);
    if (!HostTime) return;

    HostTime->QuadPart = GetVirtualSystemTime100Ns();
}

void h_KeQuerySystemTime(PLARGE_INTEGER CurrentTime) {
    h_KeQuerySystemTimePrecise(CurrentTime);
}

ULONGLONG h_KeQueryInterruptTime() {
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONGLONG h_KeQueryInterruptTimePrecise(PULONG64 QpcTimeStamp) {
    ULONG64 QpcNow = (ULONG64)GetVirtualQpcCounter();
    if (QpcTimeStamp) {
        if (auto* HostQpc = UcPtr(QpcTimeStamp)) {
            *HostQpc = QpcNow;
        } else if (auto* Uc = UnicornThread::GetCurrentEngine()) {
            uc_mem_write(Uc, (uint64_t)QpcTimeStamp, &QpcNow, sizeof(QpcNow));
        }
    }
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONGLONG h_KeQueryUnbiasedInterruptTime() {
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONG h_KeQueryActiveProcessorCount(PKAFFINITY ActiveProcessors) {
    uint64_t Count = h_KeQueryActiveProcessorCountEx(0);
    if (ActiveProcessors) {
        if (auto* HostMask = UcPtr(ActiveProcessors)) {
            *HostMask = (Count >= 64) ? ~0ULL : ((1ULL << Count) - 1ULL);
        }
    }
    return (ULONG)Count;
}

KAFFINITY h_KeQueryActiveProcessors() {
    uint64_t Count = h_KeQueryActiveProcessorCountEx(0);
    return (Count >= 64) ? ~0ULL : ((1ULL << Count) - 1ULL);
}

LONG h_KeSetPriorityThread(PVOID Thread, LONG Priority) {
    Logger::Log("{GRY}\tKeSetPriorityThread: thread=%p prio=%ld{RESET}\n", Thread, (long)Priority);
    return 8;
}

void h_KeStallExecutionProcessor(ULONG MicroSeconds) {
    int64_t Delta100Ns = (int64_t)MicroSeconds * 10LL;
    if (Delta100Ns > 0) {
        AdvanceVirtualSleep100Ns(Delta100Ns);
    }
}

NTSTATUS h_KeExpandKernelStackAndCalloutEx(PVOID Callout, PVOID Parameter, SIZE_T Size, BOOLEAN Wait, PVOID Context) {
    (void)Wait; (void)Context;
    if (!Callout)
        return STATUS_INVALID_PARAMETER;

    uint64_t StackSize = (Size > 0x20000ULL) ? PAGE_ALIGN_UP(Size + 0x4000ULL) : 0x20000ULL;
    if (StackSize > 0x100000ULL) StackSize = 0x100000ULL;

    Logger::Log("{CYN}\tKeExpandKernelStackAndCalloutEx: callout=%p param=%p size=0x%zx{RESET}\n",
        Callout, Parameter, Size);

    if (!UnicornEmu::InvokeGuestFunction((uint64_t)Callout, (uint64_t)Parameter, 0, 0, 0, 1, nullptr, 0xFF, 0xFFFFFFFFu, StackSize)) {
        return (NTSTATUS)0xC000009A;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_KeExpandKernelStackAndCallout(PVOID Callout, PVOID Parameter, SIZE_T Size) {
    return h_KeExpandKernelStackAndCalloutEx(Callout, Parameter, Size, TRUE, nullptr);
}

namespace {
struct ProcChangeRegEntry {
    uint64_t HandleUc = 0;
    uint64_t FnUc = 0;
    uint64_t CtxUc = 0;
    uint32_t Flags = 0;
};
std::mutex gProcChangeMu;
std::vector<ProcChangeRegEntry> gProcChangeRegs;
} // namespace

PVOID h_KeRegisterProcessorChangeCallback(PVOID CallbackFunction, PVOID CallbackContext, ULONG Flags) {
    if (!CallbackFunction)
        return nullptr;

    uc_engine* ActiveUc = UnicornThread::GetCurrentEngine();
    if (!ActiveUc) ActiveUc = UnicornEmu::PrimaryEngine;
    if (!ActiveUc)
        return nullptr;

    uint64_t HandleUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 32, 'cPeK');
    if (!HandleUc)
        return nullptr;

    // KE_PROCESSOR_CHANGE_ADD_EXISTING == 0x1: invoke callback for each active logical processor
    if (Flags & 0x1u) {
        uint32_t CpuCount = (uint32_t)h_KeQueryActiveProcessorCountEx(0);
        if (CpuCount == 0) CpuCount = 1;
        if (CpuCount > 16) CpuCount = 16;

        uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 64, 'xCeK');
        auto* ScratchHost = (uint8_t*)UnicornMem::UcToHost(ScratchUc);
        if (ScratchUc && ScratchHost) {
            bool Failed = false;
            for (uint32_t CpuIdx = 0; CpuIdx < CpuCount && !Failed; ++CpuIdx) {
                for (uint32_t State = 0; State <= 1; ++State) {
                    memset(ScratchHost, 0, 64);
                    WriteLe<uint32_t>(ScratchHost + 0x00, static_cast<uint32_t>(State));
                    WriteLe<uint32_t>(ScratchHost + 0x04, static_cast<uint32_t>(CpuIdx));
                    WriteLe<uint16_t>(ScratchHost + 0x08, static_cast<uint16_t>(0));
                    ScratchHost[0x0A] = (uint8_t)CpuIdx;
                    WriteLe<int32_t>(ScratchHost + 0x20, static_cast<int32_t>(0));

                    UnicornEmu::InvokeGuestFunction(
                        (uint64_t)CallbackFunction,
                        (uint64_t)CallbackContext,
                        ScratchUc,
                        ScratchUc + 0x20ULL,
                        0,
                        3,
                        nullptr,
                        0xFF,
                        CpuIdx,
                        0x20000ULL);
                    NTSTATUS OpSt = *(const NTSTATUS*)(ScratchHost + 0x20);
                    if (OpSt < 0) {
                        Logger::Log("{YEL}\tKeRegisterProcessorChangeCallback: cpu=%u state=%u aborted with 0x%08x{RESET}\n",
                            CpuIdx, State, (uint32_t)OpSt);
                        Failed = true;
                        break;
                    }
                }
            }
            UnicornMem::FreePool(ActiveUc, ScratchUc);
            if (Failed) {
                UnicornMem::FreePool(ActiveUc, HandleUc);
                return nullptr;
            }
        }
    }

    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        gProcChangeRegs.push_back(ProcChangeRegEntry{
            HandleUc, (uint64_t)CallbackFunction, (uint64_t)CallbackContext, Flags
        });
    }

    Logger::Log("{GRN}\tKeRegisterProcessorChangeCallback: fn=%p ctx=%p flags=0x%x -> handle=0x%llx{RESET}\n",
        CallbackFunction, CallbackContext, Flags, HandleUc);
    return (PVOID)HandleUc;
}

void h_KeDeregisterProcessorChangeCallback(PVOID CallbackHandle) {
    if (!CallbackHandle)
        return;
    const uint64_t HandleUc = (uint64_t)CallbackHandle;
    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        gProcChangeRegs.erase(
            std::remove_if(gProcChangeRegs.begin(), gProcChangeRegs.end(),
                [&](const ProcChangeRegEntry& E) { return E.HandleUc == HandleUc; }),
            gProcChangeRegs.end());
    }
    if (UnicornMem::IsTracked(HandleUc)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, HandleUc);
    }
}

uint32_t KeFireProcessorAddNotification(uint32_t ProcIndex) {
    uc_engine* ActiveUc = UnicornThread::GetCurrentEngine();
    if (!ActiveUc) ActiveUc = UnicornEmu::PrimaryEngine;
    if (!ActiveUc)
        return 0;

    uint32_t TotalCpus = (uint32_t)h_KeQueryActiveProcessorCountEx(0);
    if (TotalCpus == 0) TotalCpus = 1;
    const uint32_t TargetCpu = ProcIndex % TotalCpus;

    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 64, 'aPeK');
    auto* ScratchHost = ScratchUc ? (uint8_t*)UnicornMem::UcToHost(ScratchUc) : nullptr;
    if (!ScratchUc || !ScratchHost)
        return 0;

    std::vector<ProcChangeRegEntry> CopyRegs;
    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        CopyRegs = gProcChangeRegs;
    }

    uint32_t Fired = 0;
    for (uint32_t State = 0; State <= 1; ++State) {
        memset(ScratchHost, 0, 64);
        WriteLe<uint32_t>(ScratchHost + 0x00, static_cast<uint32_t>(State));
        WriteLe<uint32_t>(ScratchHost + 0x04, static_cast<uint32_t>(ProcIndex));
        WriteLe<uint16_t>(ScratchHost + 0x08, static_cast<uint16_t>((uint16_t)(ProcIndex / 64u)));
        ScratchHost[0x0A] = (uint8_t)(ProcIndex % 64u);
        WriteLe<int32_t>(ScratchHost + 0x20, static_cast<int32_t>(0));

        for (const auto& Reg : CopyRegs) {
            UnicornEmu::InvokeGuestFunction(
                Reg.FnUc, Reg.CtxUc, ScratchUc, ScratchUc + 0x20ULL,
                0, 3, nullptr, 0 /*PASSIVE_LEVEL*/, TargetCpu, 0x20000ULL);
            Fired++;
        }
        Fired += ExFireNamedSystemCallback(
            L"\\callback\\processoradd", (PVOID)ScratchUc, (PVOID)(ScratchUc + 0x20ULL));
    }

    UnicornMem::FreePool(ActiveUc, ScratchUc);
    return Fired;
}

void KeExportProcessorChangeSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    for (const auto& E : gProcChangeRegs) {
        char Buf[160] = {};
        snprintf(Buf, sizeof(Buf), "proc_change\t0x%llx\t0x%llx\t0x%llx\t0x%x\n",
            (unsigned long long)E.HandleUc,
            (unsigned long long)E.FnUc,
            (unsigned long long)E.CtxUc,
            (unsigned)E.Flags);
        Out << Buf;
    }
}

void KeImportProcessorChangeSnapshotRow(uint64_t HandleUc, uint64_t FnUc, uint64_t CtxUc, uint32_t Flags) {
    if (!HandleUc || !FnUc)
        return;
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    gProcChangeRegs.push_back(ProcChangeRegEntry{ HandleUc, FnUc, CtxUc, Flags });
}

void KeResetProcessorChangeCallbacks() {
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    gProcChangeRegs.clear();
}

ULONG h_KeCheckProcessorAffinityEx(PVOID Affinity, ULONG Processor) {
    if (!Affinity)
        return 0;
    auto* HostAff = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Affinity);
    if (!HostAff)
        return 0;
    uint16_t Count = ReadLe<uint16_t>(HostAff + 0);
    uint32_t GroupIdx = Processor / 64u;
    uint32_t BitIdx = Processor % 64u;
    if (GroupIdx >= Count)
        return 0;
    uint64_t Mask = ReadLe<uint64_t>(HostAff + 8 + GroupIdx * 8u);
    return ((Mask >> BitIdx) & 1ULL) ? 1u : 0u;
}

NTSTATUS h_KeRaiseUserException(NTSTATUS ExceptionCode) {
    return ExceptionCode;
}

ULONG h_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER ProcNumber) {
    ULONG CpuIdx = 0;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc) {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            if (const auto* HostPrcbNum = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL)) {
                CpuIdx = (ULONG)(*HostPrcbNum);
            }
        }
    }
    uint64_t Total = h_KeQueryActiveProcessorCountEx(0xFFFF);
    if (Total > 0 && CpuIdx >= (ULONG)Total) {
        CpuIdx %= (ULONG)Total;
    }
    if (ProcNumber) {
        if (auto* HostPn = UcPtr(ProcNumber)) {
            HostPn->Group = (USHORT)(CpuIdx / 64u);
            HostPn->Number = (BYTE)(CpuIdx % 64u);
            HostPn->Reserved = 0;
        }
    }
    return CpuIdx;
}

ULONG h_KeGetCurrentProcessorNumber() {
    return h_KeGetCurrentProcessorNumberEx(nullptr);
}

ULONG h_KeGetCurrentProcessorIndex() {
    return h_KeGetCurrentProcessorNumberEx(nullptr);
}

NTSTATUS h_KeGetProcessorNumberFromIndex(ULONG ProcIndex, PPROCESSOR_NUMBER ProcNumber) {
    auto* HostPn = ProcNumber ? UcPtr(ProcNumber) : nullptr;
    if (!HostPn)
        return STATUS_INVALID_PARAMETER;
    uint64_t Total = h_KeQueryActiveProcessorCountEx(0xFFFF);
    if (ProcIndex >= Total)
        return STATUS_INVALID_PARAMETER;
    HostPn->Group = (USHORT)(ProcIndex / 64u);
    HostPn->Number = (BYTE)(ProcIndex % 64u);
    HostPn->Reserved = 0;
    return STATUS_SUCCESS;
}

ULONG h_KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER ProcNumber) {
    auto* HostPn = ProcNumber ? UcPtr(ProcNumber) : nullptr;
    if (!HostPn || HostPn->Reserved != 0)
        return 0xFFFFFFFFu;
    ULONG Idx = (ULONG)HostPn->Group * 64u + (ULONG)HostPn->Number;
    if (Idx >= (ULONG)h_KeQueryActiveProcessorCountEx(0xFFFF))
        return 0xFFFFFFFFu;
    return Idx;
}

namespace {
std::atomic<uint64_t> gNtoskrnlKdbgUc{ 0 };
std::atomic<uint32_t> gNtoskrnlKdbgSize{ 0 };
std::mutex gKdbgSynthLock;

uint64_t EnsureKdbgBlockVa(uint32_t& OutSize) {
    uint64_t Existing = gNtoskrnlKdbgUc.load(std::memory_order_acquire);
    uint32_t ExistingSz = gNtoskrnlKdbgSize.load(std::memory_order_acquire);
    if (Existing && ExistingSz >= 0x300u) {
        OutSize = ExistingSz;
        return Existing;
    }
    std::lock_guard<std::mutex> G(gKdbgSynthLock);
    Existing = gNtoskrnlKdbgUc.load(std::memory_order_relaxed);
    ExistingSz = gNtoskrnlKdbgSize.load(std::memory_order_relaxed);
    if (Existing && ExistingSz >= 0x300u) {
        OutSize = ExistingSz;
        return Existing;
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint32_t KdbgSz = 0x3A0u;
    uint64_t KdbgUc = UnicornMem::AllocatePool(Uc, KdbgSz);
    uint64_t UnloadedUc = UnicornMem::AllocatePool(Uc, 0x100u);
    if (KdbgUc) {
        if (auto* Host = static_cast<uint8_t*>(UnicornMem::UcToHost(KdbgUc))) {
            memset(Host, 0, KdbgSz);
            WriteLe<uint32_t>(Host + 0x10, static_cast<uint32_t>(0x4742444Bu)); // 'KDBG'
            WriteLe<uint32_t>(Host + 0x14, static_cast<uint32_t>(KdbgSz));
            for (const auto& Mod : UnicornEmu::MappedSysMods) {
                if (_stricmp(Mod.Name.c_str(), "ntoskrnl.exe") == 0) {
                    WriteLe<uint64_t>(Host + 0x18, static_cast<uint64_t>(Mod.UcBase));
                    break;
                }
            }
            WriteLe<uint64_t>(Host + 0x48, static_cast<uint64_t>((uint64_t)Environment::PsLoadedModuleList));
            WriteLe<uint64_t>(Host + 0x220, static_cast<uint64_t>(UnloadedUc)); // MmUnloadedDrivers
        }
        gNtoskrnlKdbgSize.store(KdbgSz, std::memory_order_release);
        gNtoskrnlKdbgUc.store(KdbgUc, std::memory_order_release);
    }
    OutSize = KdbgSz;
    return KdbgUc;
}
} // namespace

void KeSetNtoskrnlKdbgBlock(uint64_t UcAddr, uint32_t Size) {
    if (UcAddr && Size >= 0x300u && Size <= 0x1000u) {
        gNtoskrnlKdbgSize.store(Size, std::memory_order_release);
        gNtoskrnlKdbgUc.store(UcAddr, std::memory_order_release);
    }
}

NTSTATUS h_KdCopyDataBlock(PVOID OutBuffer) {
    if (!OutBuffer) {
        return STATUS_INVALID_PARAMETER;
    }
    uint32_t KdbgSz = 0;
    uint64_t KdbgUc = EnsureKdbgBlockVa(KdbgSz);
    if (!KdbgUc || KdbgSz == 0) {
        return STATUS_UNSUCCESSFUL;
    }
    auto* SrcHost = static_cast<const uint8_t*>(UnicornMem::UcToHost(KdbgUc));
    if (!SrcHost) {
        return STATUS_UNSUCCESSFUL;
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBuffer, SrcHost, KdbgSz)) {
        return STATUS_INVALID_PARAMETER;
    }
    Logger::Log("{CYN}\tKdCopyDataBlock: dst=0x%llx src=0x%llx size=0x%x -> 0{RESET}\n",
        (uint64_t)OutBuffer, KdbgUc, KdbgSz);
    return STATUS_SUCCESS;
}

NTSTATUS h_KeInitializeCrashDumpHeader(
    ULONG DumpType, ULONG Flags, PVOID Buffer, ULONG BufferSize, PULONG BufferNeeded)
{
    (void)DumpType;
    (void)Flags;
    constexpr ULONG kHeaderSize = 0x2000u;
    if (BufferNeeded) {
        if (auto* HostNeed = UcPtr(BufferNeeded)) {
            *HostNeed = kHeaderSize;
        }
    }
    if (!Buffer || BufferSize < 0x1000u) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    uint32_t KdbgSz = 0;
    uint64_t KdbgUc = EnsureKdbgBlockVa(KdbgSz);
    const ULONG ZeroLen = (BufferSize < kHeaderSize) ? BufferSize : kHeaderSize;
    std::vector<uint8_t> Hdr(ZeroLen, 0);
    if (Hdr.size() >= 0x88u) {
        WriteLe<uint32_t>(Hdr.data() + 0x00, static_cast<uint32_t>(0x45474150u)); // 'PAGE'
        WriteLe<uint32_t>(Hdr.data() + 0x04, static_cast<uint32_t>(0x34365544u)); // 'DU64'
        WriteLe<uint32_t>(Hdr.data() + 0x08, static_cast<uint32_t>(15u));         // MajorVersion
        WriteLe<uint32_t>(Hdr.data() + 0x0C, static_cast<uint32_t>(26100u));
        WriteLe<uint64_t>(Hdr.data() + 0x20, static_cast<uint64_t>((uint64_t)Environment::PsLoadedModuleList));
        WriteLe<uint32_t>(Hdr.data() + 0x30, static_cast<uint32_t>(0x8664u));     // MachineImageType
        WriteLe<uint32_t>(Hdr.data() + 0x34, static_cast<uint32_t>((uint32_t)h_KeQueryActiveProcessorCountEx(0xFFFF)));
        WriteLe<uint64_t>(Hdr.data() + 0x80, static_cast<uint64_t>(KdbgUc));      // KdDebuggerDataBlock
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, Hdr.data(), Hdr.size())) {
        return STATUS_INVALID_PARAMETER;
    }
    Logger::Log("{CYN}\tKeInitializeCrashDumpHeader: buf=0x%llx size=0x%x kdbg=0x%llx (0x%x) -> 0{RESET}\n",
        (uint64_t)Buffer, BufferSize, KdbgUc, KdbgSz);
    return STATUS_SUCCESS;
}
