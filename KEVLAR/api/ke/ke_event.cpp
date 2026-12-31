#include "include/common.h"
#include "host/config/config.h"
#include "core/exec/timing_spoof.h"
#include "core/debug/gdb_stub.h"
#include "api/ob/ob_directory.h"
#include "ke_event.h"
#include "ke_apc.h"
#include "ke_sync.h"
#include "ke_timer.h"

namespace {
int64_t ComputeNetWaitAdvance100Ns(
    int64_t PreQpc, int64_t PostQpc,
    int64_t PrePauseQpc, int64_t PostPauseQpc,
    bool WasPausedAtStart,
    bool IsTimerOrExplicitTimeoutWait)
{
    if (UnicornEmu::QpcFrequency <= 0 || PostQpc <= PreQpc)
        return 0;
    if (WasPausedAtStart || GdbStub::IsPaused())
        return 0;
    int64_t PauseTicks = (PostPauseQpc > PrePauseQpc) ? (PostPauseQpc - PrePauseQpc) : 0;
    int64_t NetTicks = (PostQpc - PreQpc) - PauseTicks;
    if (NetTicks <= 0)
        return 0;
    double Raw100Ns = ((double)NetTicks * 10000000.0) / (double)UnicornEmu::QpcFrequency;
    if (!IsTimerOrExplicitTimeoutWait) {
        double Ratio = GetEffectiveEmulationSpeedRatio();
        if (Ratio > 1.0) Raw100Ns /= Ratio;
    }
    return (Raw100Ns >= 1.0) ? (int64_t)Raw100Ns : 0;
}
DWORD ComputeKernelWaitTimeoutMs(PLARGE_INTEGER Timeout, bool& OutIsInfinite) {
    OutIsInfinite = (Timeout == nullptr);
    if (!Timeout) return INFINITE;
    auto* HostTimeout = UcPtr(Timeout);
    if (!HostTimeout) {
        OutIsInfinite = false;
        return 0;
    }
    LONGLONG Val = HostTimeout->QuadPart;
    if (Val == 0) return 0;
    if (Val < 0) {
        // Relative timeout in 100-ns units
        ULONGLONG Pos = (Val == LLONG_MIN) ? (ULONGLONG)LLONG_MAX : (ULONGLONG)(-Val);
        ULONGLONG Ms = Pos / 10000ULL;
        if (Ms == 0 && Pos > 0) Ms = 1;
        if (Ms > 60000ULL) Ms = 60000ULL;
        return (DWORD)Ms;
    }
    // Positive timeout = absolute FILETIME (100-ns since Jan 1, 1601 UTC)
    int64_t NowSys = GetVirtualSystemTime100Ns();
    if (Val <= NowSys) return 0;
    uint64_t Delta100Ns = (uint64_t)(Val - NowSys);
    uint64_t Ms = Delta100Ns / 10000ULL;
    if (Ms == 0 && Delta100Ns > 0) Ms = 1;
    if (Ms > 60000ULL) Ms = 60000ULL;
    return (DWORD)Ms;
}
} // namespace

void h_KeInitializeEvent(_KEVENT* Event, _EVENT_TYPE Type, BOOLEAN State) {
    auto HostPtr = UnicornMem::UcToHost((uint64_t)Event);
    if (HostPtr) {
        auto HostEvent = (_KEVENT*)HostPtr;
        HostEvent->Header.SignalState = State ? 1 : 0;
        uint64_t WlhUcAddr = (uint64_t)Event + offsetof(_KEVENT, Header.WaitListHead);
        HostEvent->Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
        HostEvent->Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
        HostEvent->Header.Type = Type;
        WriteLe<WORD>((char*)&HostEvent->Header.Lock + 1, static_cast<WORD>(0x600));
    }

    HANDLE hEvent = CreateEventW(NULL, (Type == 0) ? TRUE : FALSE, State ? TRUE : FALSE, NULL);
    if (hEvent) HandleManager::RegisterOwnedHostHandle(hEvent);
    HandleManager::SetMap((uintptr_t)Event, (uintptr_t)hEvent);
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        MutexManager::mutex_manager.erase((uintptr_t)Event);
    }

    Logger::Log("  {GRY}Event object: {WHT}%llx{RESET}\n", Event);
}

LONG h_KeSetEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait) {
    (void)Increment;
    LONG PreviousState = 0;

    auto HostPtr = UnicornMem::UcToHost((uint64_t)Event);
    if (HostPtr) {
        auto HostEvent = (_KEVENT*)HostPtr;
        PreviousState = HostEvent->Header.SignalState;
        HostEvent->Header.SignalState = 1;
        if ((HostEvent->Header.Type == 0) && (PreviousState == 1) && !Wait) {
            auto hEv = HandleManager::GetHandle((uintptr_t)Event);
            if (hEv) SetEvent((HANDLE)hEv);
            return PreviousState;
        }
    }

    auto hEvent = HandleManager::GetHandle((uintptr_t)Event);
    if (hEvent)
        SetEvent((HANDLE)hEvent);
    return PreviousState;
}

LONG h_KeResetEvent(_KEVENT* Event) {
    LONG PreviousState = 0;
    auto HostPtr = UnicornMem::UcToHost((uint64_t)Event);
    if (HostPtr) {
        auto HostEvent = (_KEVENT*)HostPtr;
        PreviousState = HostEvent->Header.SignalState;
        HostEvent->Header.SignalState = 0;
    }
    auto hEvent = HandleManager::GetHandle((uintptr_t)Event);
    if (hEvent) {
        ResetEvent((HANDLE)hEvent);
    }
    return PreviousState;
}

void h_KeClearEvent(_KEVENT* Event) {
    (void)h_KeResetEvent(Event);
    uint64_t hMutex = 0;
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        if (MutexManager::mutex_manager.contains((uintptr_t)Event))
            hMutex = MutexManager::mutex_manager[(uintptr_t)Event];
    }
    if (hMutex)
        ReleaseMutex((HANDLE)hMutex);
}

LONG h_KeReadStateEvent(_KEVENT* Event) {
    if (!Event) return 0;
    const auto* HostEv = UcPtr((const _KEVENT*)Event);
    return (HostEv && HostEv->Header.SignalState > 0) ? 1L : 0L;
}

NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout) {
    (void)WaitReason;
    if (!Object) return STATUS_INVALID_PARAMETER;

    const uint8_t EffMode = (uint8_t)((uintptr_t)WaitMode & 1u);
    KeScopedThreadWait ScopeWait(EffMode, Alertable);
    KeDeliverPendingApcsForCurrentThread();

    auto Handle = HandleManager::GetHandle((uintptr_t)Object);
    if (!Handle) {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        if (MutexManager::mutex_manager.contains((uintptr_t)Object))
            Handle = (uintptr_t)MutexManager::mutex_manager[(uintptr_t)Object];
    }
    if (!Handle) {
        // Check if Object is a guest _DISPATCHER_HEADER already in signaled state
        if (auto* HostHdr = (_DISPATCHER_HEADER*)UnicornMem::ResolveGuestToHost((uint64_t)Object)) {
            if (HostHdr->SignalState > 0) {
                bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, false);
                return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
            }
        }
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
            return BreakSt;
        Logger::Log("{YEL}\tKeWaitForSingleObject: no handle for object %llx -> returning success{RESET}\n", Object);
        return STATUS_SUCCESS;
    }

    // Immediate non-blocking satisfaction check takes precedence over alert/user-APC break (NT semantics).
    {
        DWORD ImmRes = WaitForSingleObject((HANDLE)Handle, 0);
        if (ImmRes == WAIT_OBJECT_0 || ImmRes == WAIT_ABANDONED) {
            bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, ImmRes == WAIT_ABANDONED);
            return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
        }
    }
    {
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
            return BreakSt;
    }

    bool IsInfinite = false;
    DWORD WaitMs = ComputeKernelWaitTimeoutMs(Timeout, IsInfinite);

    auto* CurThreadCtx = UnicornThread::GetCurrent();
    auto ShouldAbortWait = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurThreadCtx && CurThreadCtx->Terminated.load(std::memory_order_acquire));
    };

    bool IsTimerObj = false;
    if (auto* HostHdr = (_DISPATCHER_HEADER*)UnicornMem::UcToHost((uint64_t)Object)) {
        IsTimerObj = (HostHdr->Type == 8 || HostHdr->Type == 9);
    }
    HANDLE ApcWakeEv = KeGetCurrentThreadApcWakeEvent();

    if (IsInfinite) {
        const DWORD ChunkMs = IsTimerObj ? 10 : 50;
        int RetryCount = 0;
        while (true) {
            if (ShouldAbortWait()) {
                if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
                return STATUS_SUCCESS;
            }
            bool WasPaused = GdbStub::IsPaused();
            int64_t PrePause = GetTotalHostPauseQpcTicks();
            LARGE_INTEGER PreQpc, PostQpc;
            QueryPerformanceCounter(&PreQpc);
            HANDLE Pair[2] = { (HANDLE)Handle, ApcWakeEv };
            DWORD PairCount = ApcWakeEv ? 2u : 1u;
            DWORD WaitResult = WaitForMultipleObjects(PairCount, Pair, FALSE, ChunkMs);
            QueryPerformanceCounter(&PostQpc);
            int64_t PostPause = GetTotalHostPauseQpcTicks();
            int64_t Adv = ComputeNetWaitAdvance100Ns(PreQpc.QuadPart, PostQpc.QuadPart, PrePause, PostPause, WasPaused, IsTimerObj);
            if (Adv > 0) AdvanceVirtualSleep100Ns(Adv);

            if (WaitResult == WAIT_OBJECT_0 || WaitResult == WAIT_ABANDONED_0) {
                bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, WaitResult == WAIT_ABANDONED_0);
                return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
            }
            if (ApcWakeEv && WaitResult == WAIT_OBJECT_0 + 1) {
                NTSTATUS BreakSt = STATUS_SUCCESS;
                if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
                    return BreakSt;
                DWORD PostApc = WaitForSingleObject((HANDLE)Handle, 0);
                if (PostApc == WAIT_OBJECT_0 || PostApc == WAIT_ABANDONED) {
                    bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, PostApc == WAIT_ABANDONED);
                    return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
                }
                continue;
            }
            if (WaitResult != WAIT_TIMEOUT) {
                return STATUS_SUCCESS;
            }

            RetryCount++;
            if (RetryCount % 200 == 0) {
                Logger::Log("{YEL}\tKeWaitForSingleObject: obj=%llx infinite wait, %ds elapsed...{RESET}\n",
                    Object, (RetryCount * (int)ChunkMs) / 1000);
            }
        }
    }

    DWORD EffectiveWaitMs = WaitMs;
    if (EffectiveWaitMs == 0) {
        DWORD WaitResult = WaitForSingleObject((HANDLE)Handle, 0);
        if (WaitResult == WAIT_TIMEOUT && IsTimerObj && !GdbStub::IsPaused()) {
            KeDrainDueTimersOnClockAdvance(15);
            WaitResult = WaitForSingleObject((HANDLE)Handle, 0);
        }
        if (WaitResult == WAIT_OBJECT_0 || WaitResult == WAIT_ABANDONED) {
            bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, WaitResult == WAIT_ABANDONED);
            return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
        }
        return 0x00000102; // STATUS_TIMEOUT
    }

    const DWORD MaxStepMs = IsTimerObj ? 10 : 50;
    const int64_t QpcFreq = (UnicornEmu::QpcFrequency > 0) ? UnicornEmu::QpcFrequency : 10000000LL;
    int64_t RemainingQpc = ((int64_t)EffectiveWaitMs * QpcFreq) / 1000LL;
    if (RemainingQpc <= 0) RemainingQpc = 1;
    while (RemainingQpc > 0) {
        if (ShouldAbortWait()) {
            if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
            return STATUS_SUCCESS;
        }
        int64_t RemCeilMs = (RemainingQpc * 1000LL + QpcFreq - 1) / QpcFreq;
        DWORD RemainingMs = (RemCeilMs > 0xFFFFFFFFLL) ? 0xFFFFFFFFu : (RemCeilMs > 0 ? (DWORD)RemCeilMs : 1u);
        DWORD StepMs = (RemainingMs > MaxStepMs) ? MaxStepMs : RemainingMs;
        bool WasPaused = GdbStub::IsPaused();
        int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc, PostQpc;
        QueryPerformanceCounter(&PreQpc);
        HANDLE Pair[2] = { (HANDLE)Handle, ApcWakeEv };
        DWORD PairCount = ApcWakeEv ? 2u : 1u;
        DWORD WaitResult = WaitForMultipleObjects(PairCount, Pair, FALSE, StepMs);
        QueryPerformanceCounter(&PostQpc);
        int64_t PostPause = GetTotalHostPauseQpcTicks();
        int64_t Adv = ComputeNetWaitAdvance100Ns(
            PreQpc.QuadPart, PostQpc.QuadPart, PrePause, PostPause, WasPaused,
            IsTimerObj || (WaitResult == WAIT_TIMEOUT));
        if (Adv > 0) AdvanceVirtualSleep100Ns(Adv);

        if (WaitResult == WAIT_OBJECT_0 || WaitResult == WAIT_ABANDONED_0) {
            bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, WaitResult == WAIT_ABANDONED_0);
            return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
        }
        if (ApcWakeEv && WaitResult == WAIT_OBJECT_0 + 1) {
            NTSTATUS BreakSt = STATUS_SUCCESS;
            if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
                return BreakSt;
            DWORD PostApc = WaitForSingleObject((HANDLE)Handle, 0);
            if (PostApc == WAIT_OBJECT_0 || PostApc == WAIT_ABANDONED) {
                bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, PostApc == WAIT_ABANDONED);
                return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
            }
            LARGE_INTEGER EndApcQpc;
            QueryPerformanceCounter(&EndApcQpc);
            int64_t EndPause = GetTotalHostPauseQpcTicks();
            if (!WasPaused && !GdbStub::IsPaused()) {
                int64_t NetTicks = (EndApcQpc.QuadPart - PreQpc.QuadPart) - (EndPause - PrePause);
                if (NetTicks <= 0) NetTicks = 1;
                RemainingQpc = (RemainingQpc > NetTicks) ? (RemainingQpc - NetTicks) : 0;
            }
            continue;
        }
        if (WaitResult != WAIT_TIMEOUT) {
            return STATUS_SUCCESS;
        }

        if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause) {
            int64_t StepTicks = ((int64_t)StepMs * QpcFreq) / 1000LL;
            int64_t NetTicks = PostQpc.QuadPart - PreQpc.QuadPart;
            int64_t Deduct = (NetTicks > StepTicks) ? NetTicks : (StepTicks > 0 ? StepTicks : 1);
            RemainingQpc = (RemainingQpc > Deduct) ? (RemainingQpc - Deduct) : 0;
        }
    }

    if (IsTimerObj && !ShouldAbortWait() && !GdbStub::IsPaused()) {
        KeDrainDueTimersOnClockAdvance(25);
        DWORD FinalRes = WaitForSingleObject((HANDLE)Handle, 0);
        if (FinalRes == WAIT_OBJECT_0 || FinalRes == WAIT_ABANDONED) {
            bool Aband = KeOnDispatcherObjectAcquired((uint64_t)Object, FinalRes == WAIT_ABANDONED);
            return Aband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
        }
    }

    return 0x00000102; // STATUS_TIMEOUT
}

NTSTATUS h_KeWaitForMutextObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout) {
    return h_KeWaitForSingleObject(Object, WaitReason, WaitMode, Alertable, Timeout);
}

NTSTATUS
h_KeWaitForMultipleObjects(ULONG Count, PVOID Object[], uint32_t WaitType, _KWAIT_REASON WaitReason, uint32_t WaitMode, BOOLEAN Alertable,
    PLARGE_INTEGER Timeout, _KWAIT_BLOCK* WaitBlockArray) {
    (void)WaitReason; (void)WaitBlockArray;
    if (Count == 0 || Count > MAXIMUM_WAIT_OBJECTS || !Object)
        return STATUS_INVALID_PARAMETER;

    auto HostObjArray = UcPtr(Object);
    if (!HostObjArray) return STATUS_INVALID_PARAMETER;

    const uint8_t EffMode = (uint8_t)(WaitMode & 1u);
    KeScopedThreadWait ScopeWait(EffMode, Alertable);
    KeDeliverPendingApcsForCurrentThread();

    std::vector<HANDLE> HandleList;
    std::vector<ULONG> OrigIndices;
    HandleList.reserve(Count + 1);
    OrigIndices.reserve(Count);
    bool AnyIsTimerObj = false;
    for (ULONG I = 0; I < Count; I++) {
        if (auto* HostHdr = (_DISPATCHER_HEADER*)UnicornMem::UcToHost((uint64_t)HostObjArray[I])) {
            if (HostHdr->Type == 8 || HostHdr->Type == 9) {
                AnyIsTimerObj = true;
            }
        }
        auto H = HandleManager::GetHandle((uintptr_t)HostObjArray[I]);
        if (!H) {
            std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
            if (MutexManager::mutex_manager.contains((uintptr_t)HostObjArray[I]))
                H = (uintptr_t)MutexManager::mutex_manager[(uintptr_t)HostObjArray[I]];
        }
        if (H) {
            HandleList.push_back((HANDLE)H);
            OrigIndices.push_back(I);
        }
    }

    if (HandleList.empty()) {
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
            return BreakSt;
        return STATUS_SUCCESS;
    }

    BOOL WaitAll = (WaitType == 0);
    auto IsSatisfiedMulti = [&](DWORD Ret) -> bool {
        return (Ret >= WAIT_OBJECT_0 && Ret < WAIT_OBJECT_0 + HandleList.size()) ||
               (Ret >= WAIT_ABANDONED_0 && Ret < WAIT_ABANDONED_0 + HandleList.size());
    };
    auto CompleteSatisfiedWait = [&](DWORD Ret) -> NTSTATUS {
        const bool IsWinAband = (Ret >= WAIT_ABANDONED_0 && Ret < WAIT_ABANDONED_0 + HandleList.size());
        if (WaitAll) {
            bool AnyAband = IsWinAband;
            for (size_t Slot = 0; Slot < OrigIndices.size(); ++Slot) {
                ULONG Idx = OrigIndices[Slot];
                bool SlotAband = IsWinAband && (Slot == (size_t)(Ret - WAIT_ABANDONED_0));
                if (KeOnDispatcherObjectAcquired((uint64_t)HostObjArray[Idx], SlotAband)) {
                    AnyAband = true;
                }
            }
            return AnyAband ? (NTSTATUS)0x00000080 : STATUS_SUCCESS;
        }
        size_t Slot = IsWinAband ? (size_t)(Ret - WAIT_ABANDONED_0) : (size_t)(Ret - WAIT_OBJECT_0);
        ULONG RealIdx = (Slot < OrigIndices.size()) ? OrigIndices[Slot] : (ULONG)Slot;
        bool Aband = IsWinAband;
        if (RealIdx < Count) {
            Aband = KeOnDispatcherObjectAcquired((uint64_t)HostObjArray[RealIdx], IsWinAband);
        }
        return (NTSTATUS)((Aband ? 0x00000080u : 0u) + RealIdx);
    };

    {
        DWORD ImmRet = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, 0);
        if (IsSatisfiedMulti(ImmRet))
            return CompleteSatisfiedWait(ImmRet);
    }
    {
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt))
            return BreakSt;
    }

    bool IsInfinite = false;
    DWORD WaitMs = ComputeKernelWaitTimeoutMs(Timeout, IsInfinite);
    auto* CurThreadCtx = UnicornThread::GetCurrent();
    auto ShouldAbortWait = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurThreadCtx && CurThreadCtx->Terminated.load(std::memory_order_acquire));
    };

    HANDLE ApcWakeEv = KeGetCurrentThreadApcWakeEvent();
    const bool CanMuxApcWake = (!WaitAll && ApcWakeEv != nullptr && HandleList.size() < MAXIMUM_WAIT_OBJECTS);
    std::vector<HANDLE> MuxHandles = HandleList;
    if (CanMuxApcWake) {
        MuxHandles.push_back(ApcWakeEv);
    }

    auto StepMultiWait = [&](DWORD SliceMs, NTSTATUS& OutEarlyStatus) -> bool {
        bool WasPaused = GdbStub::IsPaused();
        int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc, PostQpc;
        QueryPerformanceCounter(&PreQpc);

        DWORD Ret = WAIT_TIMEOUT;
        bool WokeByApc = false;
        if (CanMuxApcWake) {
            Ret = WaitForMultipleObjects((DWORD)MuxHandles.size(), MuxHandles.data(), FALSE, SliceMs);
            if (Ret == WAIT_OBJECT_0 + (DWORD)HandleList.size()) {
                WokeByApc = true;
            }
        } else if (WaitAll && ApcWakeEv) {
            Ret = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), TRUE, 0);
            if (!IsSatisfiedMulti(Ret)) {
                DWORD SubSlice = (SliceMs > 10) ? 10 : SliceMs;
                DWORD WakeRes = WaitForSingleObject(ApcWakeEv, SubSlice);
                if (WakeRes == WAIT_OBJECT_0) {
                    WokeByApc = true;
                }
                Ret = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), TRUE, 0);
            }
        } else {
            Ret = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, SliceMs);
        }

        QueryPerformanceCounter(&PostQpc);
        int64_t PostPause = GetTotalHostPauseQpcTicks();
        int64_t Adv = ComputeNetWaitAdvance100Ns(
            PreQpc.QuadPart, PostQpc.QuadPart, PrePause, PostPause, WasPaused,
            AnyIsTimerObj || (Ret == WAIT_TIMEOUT && !WokeByApc));
        if (Adv > 0) AdvanceVirtualSleep100Ns(Adv);

        if (IsSatisfiedMulti(Ret)) {
            OutEarlyStatus = CompleteSatisfiedWait(Ret);
            return true;
        }
        if (WokeByApc) {
            NTSTATUS BreakSt = STATUS_SUCCESS;
            if (KeServiceWaitApcsAndAlerts(EffMode, Alertable, BreakSt)) {
                OutEarlyStatus = BreakSt;
                return true;
            }
            DWORD PostRet = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, 0);
            if (IsSatisfiedMulti(PostRet)) {
                OutEarlyStatus = CompleteSatisfiedWait(PostRet);
                return true;
            }
            return false;
        }
        if (Ret != WAIT_TIMEOUT) {
            OutEarlyStatus = STATUS_SUCCESS;
            return true;
        }
        return false;
    };

    if (IsInfinite) {
        const DWORD ChunkMs = AnyIsTimerObj ? 10 : 50;
        int RetryCount = 0;
        while (true) {
            if (ShouldAbortWait()) {
                if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
                return STATUS_SUCCESS;
            }
            NTSTATUS EarlySt = STATUS_SUCCESS;
            if (StepMultiWait(ChunkMs, EarlySt))
                return EarlySt;

            RetryCount++;
            if (RetryCount % 600 == 0) {
                Logger::Log("{YEL}\tKeWaitForMultipleObjects: count=%u infinite wait, %ds elapsed...{RESET}\n",
                    Count, (RetryCount * (int)ChunkMs) / 1000);
            }
        }
    }

    DWORD RemainingMs = WaitMs;
    if (RemainingMs == 0) {
        DWORD Ret = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, 0);
        if (Ret == WAIT_TIMEOUT && AnyIsTimerObj && !GdbStub::IsPaused()) {
            KeDrainDueTimersOnClockAdvance(15);
            Ret = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, 0);
        }
        if (Ret == WAIT_TIMEOUT) return 0x00000102;
        if (IsSatisfiedMulti(Ret))
            return CompleteSatisfiedWait(Ret);
        return STATUS_SUCCESS;
    }

    const DWORD MaxStepMs = (AnyIsTimerObj || (WaitAll && ApcWakeEv)) ? 10 : 50;
    const int64_t QpcFreq = (UnicornEmu::QpcFrequency > 0) ? UnicornEmu::QpcFrequency : 10000000LL;
    int64_t RemainingQpc = ((int64_t)WaitMs * QpcFreq) / 1000LL;
    if (RemainingQpc <= 0) RemainingQpc = 1;
    while (RemainingQpc > 0) {
        if (ShouldAbortWait()) {
            if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
            return STATUS_SUCCESS;
        }
        int64_t RemCeilMs = (RemainingQpc * 1000LL + QpcFreq - 1) / QpcFreq;
        DWORD RemainingMs = (RemCeilMs > 0xFFFFFFFFLL) ? 0xFFFFFFFFu : (RemCeilMs > 0 ? (DWORD)RemCeilMs : 1u);
        DWORD StepMs = (RemainingMs > MaxStepMs) ? MaxStepMs : RemainingMs;
        bool WasPaused = GdbStub::IsPaused();
        int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER IterPreQpc, IterPostQpc;
        QueryPerformanceCounter(&IterPreQpc);
        NTSTATUS EarlySt = STATUS_SUCCESS;
        if (StepMultiWait(StepMs, EarlySt))
            return EarlySt;
        QueryPerformanceCounter(&IterPostQpc);
        int64_t PostPause = GetTotalHostPauseQpcTicks();
        if (!WasPaused && !GdbStub::IsPaused()) {
            int64_t NetTicks = (IterPostQpc.QuadPart - IterPreQpc.QuadPart) - (PostPause - PrePause);
            if (NetTicks <= 0) NetTicks = 1;
            RemainingQpc = (RemainingQpc > NetTicks) ? (RemainingQpc - NetTicks) : 0;
        }
    }

    if (AnyIsTimerObj && !ShouldAbortWait() && !GdbStub::IsPaused()) {
        KeDrainDueTimersOnClockAdvance(25);
        DWORD FinalRet = WaitForMultipleObjects((DWORD)HandleList.size(), HandleList.data(), WaitAll, 0);
        if (IsSatisfiedMulti(FinalRet)) {
            return CompleteSatisfiedWait(FinalRet);
        }
    }

    return 0x00000102;
}

NTSTATUS h_ZwCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, uint32_t EventType, BOOLEAN InitialState) {
    return ObjectDirectoryManager::CreateNamedOrAnonEvent(EventHandle, DesiredAccess, ObjectAttributes, EventType, InitialState);
}

NTSTATUS h_ZwSetEvent(HANDLE EventHandle, PLONG PreviousState) {
    if (!EventHandle)
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    if (PreviousState) {
        if (auto* HPrev = UcPtr(PreviousState)) *HPrev = 0;
    }
    uint64_t TargetEvUc = ((uint64_t)(uintptr_t)EventHandle >= 0xFFFF000000000000ULL)
        ? (uint64_t)(uintptr_t)EventHandle
        : (uint64_t)HandleManager::GetKernelObject((uintptr_t)EventHandle);
    if (TargetEvUc != 0) {
        LONG Prev = h_KeSetEvent((_KEVENT*)TargetEvUc, 0, FALSE);
        if (PreviousState) { if (auto* HPrev = UcPtr(PreviousState)) *HPrev = Prev; }
        return STATUS_SUCCESS;
    }
    if (!HandleManager::IsOwnedHostHandle(EventHandle))
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    SetEvent(EventHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwResetEvent(HANDLE EventHandle, PLONG PreviousState) {
    if (!EventHandle)
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    if (PreviousState) {
        if (auto* HPrev = UcPtr(PreviousState)) *HPrev = 0;
    }
    uint64_t TargetEvUc = ((uint64_t)(uintptr_t)EventHandle >= 0xFFFF000000000000ULL)
        ? (uint64_t)(uintptr_t)EventHandle
        : (uint64_t)HandleManager::GetKernelObject((uintptr_t)EventHandle);
    if (TargetEvUc != 0) {
        LONG Prev = h_KeResetEvent((_KEVENT*)TargetEvUc);
        if (PreviousState) { if (auto* HPrev = UcPtr(PreviousState)) *HPrev = Prev; }
        return STATUS_SUCCESS;
    }
    if (!HandleManager::IsOwnedHostHandle(EventHandle))
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    ResetEvent(EventHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwClearEvent(HANDLE EventHandle) {
    return h_ZwResetEvent(EventHandle, nullptr);
}

NTSTATUS h_ZwWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout) {
    if (!Handle)
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    uint8_t Mode = 0;
    if (const auto* Eth = UnicornThread::GetCurrentEthread()) {
        Mode = (Eth->Tcb.PreviousMode & 1) ? 1u : 0u;
    }
    void* ModeArg = (void*)(uintptr_t)Mode;
    uint64_t Raw = (uint64_t)(uintptr_t)Handle;
    if (Raw >= 0xFFFF000000000000ULL || HandleManager::GetHandle((uintptr_t)Handle)) {
        return h_KeWaitForSingleObject((PVOID)Handle, nullptr, ModeArg, Alertable, Timeout);
    }
    if (uintptr_t MappedObj = HandleManager::GetKernelObject((uintptr_t)Handle)) {
        return h_KeWaitForSingleObject((PVOID)MappedObj, nullptr, ModeArg, Alertable, Timeout);
    }
    uint64_t Masked = Raw & ~0x8000000000000000ULL;
    if (auto* ThrCtx = UnicornThread::FindByThreadId(Masked)) {
        if (ThrCtx->EthreadUcAddr)
            return h_KeWaitForSingleObject((PVOID)ThrCtx->EthreadUcAddr, nullptr, ModeArg, Alertable, Timeout);
    }
    if (!HandleManager::IsOwnedHostHandle(Handle)) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    KeScopedThreadWait ScopeWait(Mode, Alertable);
    KeDeliverPendingApcsForCurrentThread();
    if (WaitForSingleObject(Handle, 0) != WAIT_TIMEOUT)
        return STATUS_SUCCESS;
    {
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakSt))
            return BreakSt;
    }

    bool IsInfinite = false;
    DWORD WaitMs = ComputeKernelWaitTimeoutMs(Timeout, IsInfinite);
    auto* CurThreadCtx = UnicornThread::GetCurrent();
    auto ShouldAbortWait = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurThreadCtx && CurThreadCtx->Terminated.load(std::memory_order_acquire));
    };
    HANDLE ApcWakeEv = KeGetCurrentThreadApcWakeEvent();

    if (IsInfinite) {
        while (!ShouldAbortWait()) {
            bool WasPaused = GdbStub::IsPaused();
            int64_t PrePause = GetTotalHostPauseQpcTicks();
            LARGE_INTEGER PreQpc, PostQpc;
            QueryPerformanceCounter(&PreQpc);
            HANDLE Pair[2] = { Handle, ApcWakeEv };
            DWORD PairCount = ApcWakeEv ? 2u : 1u;
            DWORD Res = WaitForMultipleObjects(PairCount, Pair, FALSE, 50);
            QueryPerformanceCounter(&PostQpc);
            int64_t PostPause = GetTotalHostPauseQpcTicks();
            int64_t Adv = ComputeNetWaitAdvance100Ns(PreQpc.QuadPart, PostQpc.QuadPart, PrePause, PostPause, WasPaused, false);
            if (Adv > 0) AdvanceVirtualSleep100Ns(Adv);
            if (Res == WAIT_OBJECT_0 || Res == WAIT_ABANDONED_0)
                return STATUS_SUCCESS;
            if (ApcWakeEv && Res == WAIT_OBJECT_0 + 1) {
                NTSTATUS BreakSt = STATUS_SUCCESS;
                if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakSt))
                    return BreakSt;
                if (WaitForSingleObject(Handle, 0) != WAIT_TIMEOUT)
                    return STATUS_SUCCESS;
                continue;
            }
            if (Res != WAIT_TIMEOUT)
                return STATUS_SUCCESS;
        }
        if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
        return STATUS_SUCCESS;
    }

    if (WaitMs == 0)
        return (WaitForSingleObject(Handle, 0) != WAIT_TIMEOUT) ? STATUS_SUCCESS : 0x00000102;

    const int64_t QpcFreq = (UnicornEmu::QpcFrequency > 0) ? UnicornEmu::QpcFrequency : 10000000LL;
    int64_t RemainingQpc = ((int64_t)WaitMs * QpcFreq) / 1000LL;
    if (RemainingQpc <= 0) RemainingQpc = 1;
    while (RemainingQpc > 0) {
        if (ShouldAbortWait()) {
            if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
            return STATUS_SUCCESS;
        }
        int64_t RemCeilMs = (RemainingQpc * 1000LL + QpcFreq - 1) / QpcFreq;
        DWORD Rem = (RemCeilMs > 0xFFFFFFFFLL) ? 0xFFFFFFFFu : (RemCeilMs > 0 ? (DWORD)RemCeilMs : 1u);
        DWORD Step = (Rem > 50) ? 50 : Rem;
        bool WasPaused = GdbStub::IsPaused();
        int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc, PostQpc;
        QueryPerformanceCounter(&PreQpc);
        HANDLE Pair[2] = { Handle, ApcWakeEv };
        DWORD PairCount = ApcWakeEv ? 2u : 1u;
        DWORD Res = WaitForMultipleObjects(PairCount, Pair, FALSE, Step);
        QueryPerformanceCounter(&PostQpc);
        int64_t PostPause = GetTotalHostPauseQpcTicks();
        int64_t Adv = ComputeNetWaitAdvance100Ns(
            PreQpc.QuadPart, PostQpc.QuadPart, PrePause, PostPause, WasPaused, Res == WAIT_TIMEOUT);
        if (Adv > 0) AdvanceVirtualSleep100Ns(Adv);
        if (Res == WAIT_OBJECT_0 || Res == WAIT_ABANDONED_0)
            return STATUS_SUCCESS;
        if (ApcWakeEv && Res == WAIT_OBJECT_0 + 1) {
            NTSTATUS BreakSt = STATUS_SUCCESS;
            if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakSt))
                return BreakSt;
            if (WaitForSingleObject(Handle, 0) != WAIT_TIMEOUT)
                return STATUS_SUCCESS;
            LARGE_INTEGER EndApcQpc;
            QueryPerformanceCounter(&EndApcQpc);
            int64_t EndPause = GetTotalHostPauseQpcTicks();
            if (!WasPaused && !GdbStub::IsPaused()) {
                int64_t NetTicks = (EndApcQpc.QuadPart - PreQpc.QuadPart) - (EndPause - PrePause);
                if (NetTicks <= 0) NetTicks = 1;
                RemainingQpc = (RemainingQpc > NetTicks) ? (RemainingQpc - NetTicks) : 0;
            }
            continue;
        }
        if (Res != WAIT_TIMEOUT)
            return STATUS_SUCCESS;
        if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause) {
            int64_t StepTicks = ((int64_t)Step * QpcFreq) / 1000LL;
            int64_t NetTicks = PostQpc.QuadPart - PreQpc.QuadPart;
            int64_t Deduct = (NetTicks > StepTicks) ? NetTicks : (StepTicks > 0 ? StepTicks : 1);
            RemainingQpc = (RemainingQpc > Deduct) ? (RemainingQpc - Deduct) : 0;
        }
    }
    return 0x00000102; // STATUS_TIMEOUT
}
