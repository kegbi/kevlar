#include "include/common.h"
#include "ke_timer.h"
#include "core/debug/gdb_stub.h"
#include "core/exec/timing_spoof.h"
#include "core/process/unicorn_threading.h"
#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <ostream>
#include <unordered_map>
#include <unordered_set>

namespace {
struct ActiveVirtualTimerDeadline {
    uint64_t Generation = 0;
    uint64_t DpcUc = 0;
    bool IsSystemTimeDeadline = false;
    int64_t VirtDeadline100Ns = 0;
    int64_t Period100Ns = 0;
};

std::mutex gTimerStateLock;
std::condition_variable gTimerWakeCv;
std::unordered_map<uint64_t, uint64_t> gTimerGeneration;
std::unordered_map<uint64_t, ActiveVirtualTimerDeadline> gActiveTimerDeadlines;

std::mutex gDpcQueueLock;
std::condition_variable gDpcQueueCv;
std::unordered_set<uint64_t> gQueuedDpcSet;
uint64_t gInFlightDpcCount = 0;
uint64_t gInFlightTimerThreads = 0;

uint32_t DecodeDpcTargetCpu(const _KDPC* HostDpc) {
    if (!HostDpc) return 0xFFFFFFFFu;
    uint32_t Cpu = 0xFFFFFFFFu;
    if (HostDpc->Number >= 0x800u) {
        Cpu = (uint32_t)(HostDpc->Number - 0x800u);
    } else if (HostDpc->Number >= 500u) {
        Cpu = (uint32_t)(HostDpc->Number - 500u);
    } else if (HostDpc->Number >= 32u) {
        Cpu = (uint32_t)(HostDpc->Number - 32u);
    }
    if (Cpu != 0xFFFFFFFFu) {
        uint32_t Total = KevlarGlobal::GetVirtualProcessorCount();
        if (Total > 0 && Cpu >= Total) {
            Cpu %= Total;
        }
    }
    return Cpu;
}

bool IsDebuggerPauseActive() {
    return IsHostPauseActive() || GdbStub::IsPaused();
}

bool HasVirtualDeadlinePassed(bool IsSystemTimeDeadline, int64_t VirtDeadline100Ns) {
    if (IsDebuggerPauseActive())
        return false;
    int64_t NowVirt = IsSystemTimeDeadline
        ? GetVirtualSystemTime100Ns()
        : GetVirtualInterruptTime100Ns();
    return NowVirt >= VirtDeadline100Ns;
}

void EnsureTimerWin32Event(_KTIMER* Timer, uint32_t Type, bool ForceRecreate = false) {
    if (!Timer) return;
    const uintptr_t Key = (uintptr_t)Timer;
    if (ForceRecreate) {
        HANDLE OldMutex = nullptr;
        {
            std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
            auto It = MutexManager::mutex_manager.find(Key);
            if (It != MutexManager::mutex_manager.end()) {
                OldMutex = (HANDLE)It->second;
                MutexManager::mutex_manager.erase(It);
            }
        }
        HANDLE OldEv = (HANDLE)HandleManager::GetHandle(Key);
        HANDLE NewEv = CreateEventW(NULL, (Type == 0) ? TRUE : FALSE, FALSE, NULL);
        if (NewEv) {
            HandleManager::RegisterOwnedHostHandle(NewEv);
            HandleManager::SetMap(Key, (uintptr_t)NewEv);
        }
        if (OldEv && OldEv != NewEv) {
            HandleManager::UnregisterOwnedHostHandle(OldEv);
            CloseHandle(OldEv);
        }
        if (OldMutex && OldMutex != OldEv && OldMutex != NewEv) {
            HandleManager::UnregisterOwnedHostHandle(OldMutex);
            CloseHandle(OldMutex);
        }
        return;
    }
    auto Existing = HandleManager::GetHandle(Key);
    if (!Existing) {
        // NotificationTimer (0) -> manual-reset; SynchronizationTimer (1) -> auto-reset
        HANDLE hEv = CreateEventW(NULL, (Type == 0) ? TRUE : FALSE, FALSE, NULL);
        if (hEv) {
            HandleManager::RegisterOwnedHostHandle(hEv);
            HandleManager::SetMap(Key, (uintptr_t)hEv);
        }
    } else {
        ResetEvent((HANDLE)Existing);
    }
}
} // namespace

bool KeHasActiveVirtualTimers() {
    std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
    return !gActiveTimerDeadlines.empty();
}

void KeNotifyTimerVirtualClockAdvanced() {
    gTimerWakeCv.notify_all();
}

void KeDrainDueTimersOnClockAdvance(DWORD MaxWaitMs) {
    if (IsDebuggerPauseActive() || KevlarGlobal::StopRequested)
        return;
    KeNotifyTimerVirtualClockAdvanced();

    auto AnyTimerCurrentlyDue = []() -> bool {
        if (IsDebuggerPauseActive() || KevlarGlobal::StopRequested)
            return false;
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        for (const auto& [Key, Dl] : gActiveTimerDeadlines) {
            auto GenIt = gTimerGeneration.find(Key);
            if (GenIt == gTimerGeneration.end() || GenIt->second != Dl.Generation)
                continue;
            if (HasVirtualDeadlinePassed(Dl.IsSystemTimeDeadline, Dl.VirtDeadline100Ns))
                return true;
        }
        return false;
    };

    DWORD Steps = (MaxWaitMs / 5u) + 1u;
    for (DWORD Step = 0; Step < Steps && !KevlarGlobal::StopRequested && !IsDebuggerPauseActive(); ++Step) {
        bool HasDue = AnyTimerCurrentlyDue();
        uint64_t InFlightDpcs = 0;
        {
            std::lock_guard<std::mutex> DGuard(gDpcQueueLock);
            InFlightDpcs = gInFlightDpcCount;
        }
        if (!HasDue && InFlightDpcs == 0)
            break;
        gTimerWakeCv.notify_all();
        std::unique_lock<std::mutex> DGuard(gDpcQueueLock);
        gDpcQueueCv.wait_for(DGuard, std::chrono::milliseconds(5));
    }
}

BOOLEAN h_KeSetTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, _KDPC* Dpc) {
    return h_KeSetTimerEx(Timer, DueTime, 0, Dpc);
}

void h_KeInitializeTimer(_KTIMER* Timer) {
    h_KeInitializeTimerEx(Timer, 0 /* NotificationTimer */);
}

BOOLEAN h_KeCancelTimer(_KTIMER* Timer) {
    if (!Timer) return FALSE;
    uint64_t TimerKey = (uint64_t)Timer;
    bool WasActive = false;
    {
        std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
        if (TimerManager::timer_manager.contains(Timer)) {
            WasActive = true;
            TimerManager::timer_manager.erase(Timer);
        }
    }
    {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        gTimerGeneration[TimerKey]++;
        gActiveTimerDeadlines.erase(TimerKey);
    }
    gTimerWakeCv.notify_all();
    gDpcQueueCv.notify_all();
    return WasActive ? TRUE : FALSE;
}

BOOLEAN h_KeReadStateTimer(_KTIMER* timer) {
    if (!timer) return FALSE;
    auto HostTimer = UcPtr(timer);
    if (!HostTimer) return FALSE;
    if (HostTimer->Header.SignalState > 0) return TRUE;
    if (IsDebuggerPauseActive()) return FALSE;

    const uint64_t TimerKey = (uint64_t)timer;
    bool IsDue = false;
    uint64_t DueGen = 0;
    bool DueIsSys = false;
    int64_t DueDeadline = 0;
    int64_t DuePeriod100Ns = 0;
    {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        auto DlIt = gActiveTimerDeadlines.find(TimerKey);
        if (DlIt != gActiveTimerDeadlines.end()) {
            auto GenIt = gTimerGeneration.find(TimerKey);
            if (GenIt != gTimerGeneration.end() && GenIt->second == DlIt->second.Generation) {
                if (HasVirtualDeadlinePassed(DlIt->second.IsSystemTimeDeadline, DlIt->second.VirtDeadline100Ns)) {
                    IsDue = true;
                    DueGen = DlIt->second.Generation;
                    DueIsSys = DlIt->second.IsSystemTimeDeadline;
                    DueDeadline = DlIt->second.VirtDeadline100Ns;
                    DuePeriod100Ns = DlIt->second.Period100Ns;
                }
            }
        }
    }
    if (!IsDue)
        return (HostTimer->Header.SignalState > 0) ? TRUE : FALSE;

    bool HasDpcRoutine = false;
    if (HostTimer->Dpc) {
        if (const auto* HostDpc = UcPtr(HostTimer->Dpc)) {
            HasDpcRoutine = (HostDpc->DeferredRoutine != nullptr);
        }
    }
    if (HasDpcRoutine) {
        gTimerWakeCv.notify_all();
        auto* CurUc = UnicornThread::GetCurrentEngine();
        if (UnicornEmu::GetEngineIrql(CurUc) < 2) {
            KeDrainDueTimersOnClockAdvance(25);
        }
        return (HostTimer->Header.SignalState > 0) ? TRUE : FALSE;
    }

    bool Transitioned = false;
    const int64_t EffPeriod100Ns = (DuePeriod100Ns > 0)
        ? DuePeriod100Ns
        : ((HostTimer->Period > 0) ? ((int64_t)HostTimer->Period * 10000LL) : 0LL);
    if (EffPeriod100Ns <= 0) {
        {
            std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
            auto GenIt = gTimerGeneration.find(TimerKey);
            if (GenIt != gTimerGeneration.end() && GenIt->second == DueGen) {
                gTimerGeneration[TimerKey]++;
                gActiveTimerDeadlines.erase(TimerKey);
                Transitioned = true;
            }
        }
        if (Transitioned) {
            std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
            TimerManager::timer_manager.erase(timer);
        }
    } else {
        const int64_t NowInt = GetVirtualInterruptTime100Ns();
        const int64_t BaseInt = DueIsSys ? NowInt : DueDeadline;
        const int64_t NextIntDeadline = (std::max)(BaseInt + EffPeriod100Ns, NowInt + EffPeriod100Ns);
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        auto GenIt = gTimerGeneration.find(TimerKey);
        auto DlIt = gActiveTimerDeadlines.find(TimerKey);
        if (GenIt != gTimerGeneration.end() && GenIt->second == DueGen &&
            DlIt != gActiveTimerDeadlines.end() && DlIt->second.VirtDeadline100Ns == DueDeadline) {
            DlIt->second.IsSystemTimeDeadline = false;
            DlIt->second.VirtDeadline100Ns = NextIntDeadline;
            DlIt->second.Period100Ns = EffPeriod100Ns;
            Transitioned = true;
        }
    }
    if (Transitioned) {
        HostTimer->Header.SignalState = 1;
        if (auto hEv = HandleManager::GetHandle((uintptr_t)timer)) {
            SetEvent((HANDLE)hEv);
        }
        gTimerWakeCv.notify_all();
    }
    return (HostTimer->Header.SignalState > 0) ? TRUE : FALSE;
}

void h_KeInitializeDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext) {
    if (!Dpc) return;
    auto HostDpc = UcPtr((_KDPC*)Dpc);
    if (!HostDpc) return;
    memset(HostDpc, 0, sizeof(_KDPC));
    HostDpc->Type = 0x13;
    HostDpc->Importance = 1;
    HostDpc->DeferredRoutine = (decltype(HostDpc->DeferredRoutine))DeferredRoutine;
    HostDpc->DeferredContext = DeferredContext;
}

BOOLEAN h_KeInsertQueueDpc(_KDPC* Dpc, PVOID SystemArgument1, PVOID SystemArgument2) {
    if (!Dpc) return FALSE;
    auto HostDpc = UcPtr(Dpc);
    if (!HostDpc) return FALSE;
    uint64_t Routine = (uint64_t)HostDpc->DeferredRoutine;
    uint64_t Context = (uint64_t)HostDpc->DeferredContext;
    uint32_t TargetCpu = DecodeDpcTargetCpu(HostDpc);
    Logger::Log("{YEL}\tKeInsertQueueDpc: dpc=%llx routine=%llx ctx=%llx arg1=%llx arg2=%llx{RESET}\n",
        (uint64_t)Dpc, Routine, Context, (uint64_t)SystemArgument1, (uint64_t)SystemArgument2);
    if (!Routine) return TRUE;

    const uint64_t DpcKey = (uint64_t)Dpc;
    {
        std::lock_guard<std::mutex> G(gDpcQueueLock);
        if (gQueuedDpcSet.contains(DpcKey))
            return FALSE;
        gQueuedDpcSet.insert(DpcKey);
        gInFlightDpcCount++;
    }

    struct QueuedDpcInfo {
        uint64_t Routine;
        uint64_t Dpc;
        uint64_t Context;
        uint64_t Arg1;
        uint64_t Arg2;
        uint32_t TargetCpu;
    };
    static auto ClaimQueuedDpc = [](uint64_t DpcAddr) -> bool {
        std::lock_guard<std::mutex> G(gDpcQueueLock);
        auto It = gQueuedDpcSet.find(DpcAddr);
        if (It != gQueuedDpcSet.end()) {
            gQueuedDpcSet.erase(It);
            return !KevlarGlobal::StopRequested;
        }
        return false;
    };
    static auto FinishInFlightDpc = []() {
        {
            std::lock_guard<std::mutex> G(gDpcQueueLock);
            if (gInFlightDpcCount > 0) gInFlightDpcCount--;
        }
        gDpcQueueCv.notify_all();
    };
    static auto RunDpcBodySeh = [](QueuedDpcInfo* QI) {
        __try {
            Sleep(5);
            if (ClaimQueuedDpc(QI->Dpc)) {
                UnicornEmu::InvokeGuestFunction(
                    QI->Routine, QI->Dpc, QI->Context, QI->Arg1, QI->Arg2,
                    4, nullptr, 2 /* DISPATCH_LEVEL */, QI->TargetCpu, 0x40000ULL);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Logger::Log("{RED}KeInsertQueueDpc thread exception 0x%08x{RESET}\n", GetExceptionCode());
        }
    };
    auto* Info = new QueuedDpcInfo{ Routine, DpcKey, Context, (uint64_t)SystemArgument1, (uint64_t)SystemArgument2, TargetCpu };
    HANDLE hThread = CreateThread(nullptr, 0, [](LPVOID Param) -> DWORD {
        auto* QI = (QueuedDpcInfo*)Param;
        RunDpcBodySeh(QI);
        FinishInFlightDpc();
        delete QI;
        return 0;
    }, Info, 0, nullptr);
    if (!hThread) {
        std::lock_guard<std::mutex> G(gDpcQueueLock);
        gQueuedDpcSet.erase(DpcKey);
        if (gInFlightDpcCount > 0) gInFlightDpcCount--;
        gDpcQueueCv.notify_all();
        delete Info;
        return FALSE;
    }
    CloseHandle(hThread);
    return TRUE;
}

BOOLEAN h_KeRemoveQueueDpc(_KDPC* Dpc) {
    if (!Dpc) return FALSE;
    std::lock_guard<std::mutex> G(gDpcQueueLock);
    auto It = gQueuedDpcSet.find((uint64_t)Dpc);
    if (It == gQueuedDpcSet.end())
        return FALSE;
    gQueuedDpcSet.erase(It);
    return TRUE;
}

bool KeHasQueuedOrRunningDpcs() {
    std::lock_guard<std::mutex> G(gDpcQueueLock);
    return gInFlightDpcCount > 0 || !gQueuedDpcSet.empty();
}

void h_KeSetImportanceDpc(_KDPC* Dpc, uint32_t Importance) {
    if (!Dpc) return;
    if (auto* HostDpc = UcPtr(Dpc)) {
        HostDpc->Importance = (UCHAR)Importance;
    }
}

void h_KeSetTargetProcessorDpc(_KDPC* Dpc, CCHAR Number) {
    if (!Dpc) return;
    if (auto* HostDpc = UcPtr(Dpc)) {
        HostDpc->Number = (USHORT)(0x800u + (UCHAR)Number);
    }
}

NTSTATUS h_KeSetTargetProcessorDpcEx(_KDPC* Dpc, PVOID ProcNumber) {
    if (!Dpc || !ProcNumber) return STATUS_INVALID_PARAMETER;
    auto* HostDpc = UcPtr(Dpc);
    auto* HostPn = UcPtr((PROCESSOR_NUMBER*)ProcNumber);
    if (!HostDpc || !HostPn || HostPn->Reserved != 0)
        return STATUS_INVALID_PARAMETER;
    uint32_t Idx = (uint32_t)HostPn->Group * 64u + (uint32_t)HostPn->Number;
    if (Idx >= KevlarGlobal::GetVirtualProcessorCount())
        return STATUS_INVALID_PARAMETER;
    HostDpc->Number = (USHORT)(0x800u + Idx);
    return STATUS_SUCCESS;
}

void h_KeFlushQueuedDpcs() {
    std::unique_lock<std::mutex> G(gDpcQueueLock);
    for (int Step = 0; Step < 200 && gInFlightDpcCount > 0 && !KevlarGlobal::StopRequested; ++Step) {
        gDpcQueueCv.wait_for(G, std::chrono::milliseconds(25));
    }
}

void KeDrainAllTimersAndDpcs(DWORD MaxWaitMs) {
    gTimerWakeCv.notify_all();
    DWORD Steps = (MaxWaitMs / 20u) + 1u;
    std::unique_lock<std::mutex> G(gDpcQueueLock);
    for (DWORD Step = 0; Step < Steps && (gInFlightDpcCount > 0 || gInFlightTimerThreads > 0); ++Step) {
        gTimerWakeCv.notify_all();
        gDpcQueueCv.wait_for(G, std::chrono::milliseconds(20));
    }
}

void h_KeInitializeTimerEx(_KTIMER* Timer, uint32_t Type) {
    if (!Timer) return;
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return;
    memset(HostTimer, 0, sizeof(_KTIMER));
    HostTimer->Header.Type = (UCHAR)(8 + (Type & 1)); // TimerNotificationObject(8) / TimerSynchronizationObject(9)
    HostTimer->Header.Size = (UCHAR)(sizeof(_KTIMER) / sizeof(LONG));
    uint64_t WlhUcAddr = (uint64_t)Timer + offsetof(_KTIMER, Header.WaitListHead);
    HostTimer->Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
    HostTimer->Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
    uint64_t TleUcAddr = (uint64_t)Timer + offsetof(_KTIMER, TimerListEntry);
    HostTimer->TimerListEntry.Flink = (PLIST_ENTRY)TleUcAddr;
    HostTimer->TimerListEntry.Blink = (PLIST_ENTRY)TleUcAddr;
    HostTimer->Header.SignalState = 0;
    EnsureTimerWin32Event(Timer, Type & 1, true);
}

void KeDestroyTimerWin32Event(_KTIMER* Timer) {
    if (!Timer) return;
    h_KeCancelTimer(Timer);
    const uintptr_t Key = (uintptr_t)Timer;
    if (uintptr_t OldEv = HandleManager::RemoveMap(Key)) {
        HandleManager::UnregisterOwnedHostHandle((HANDLE)OldEv);
        CloseHandle((HANDLE)OldEv);
    }
    {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        gTimerGeneration.erase((uint64_t)Timer);
        gActiveTimerDeadlines.erase((uint64_t)Timer);
    }
}

BOOLEAN h_KeSetCoalescableTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, ULONG Period, ULONG TolerableDelay, _KDPC* Dpc) {
    (void)TolerableDelay;
    return h_KeSetTimerEx(Timer, DueTime, (LONG)Period, Dpc);
}

BOOLEAN h_KeSetTimerEx(_KTIMER* Timer, LARGE_INTEGER DueTime, LONG Period, _KDPC* Dpc) {
    const int64_t Period100Ns = (Period > 0) ? ((int64_t)Period * 10000LL) : 0LL;
    return KeSetTimerEx100Ns(Timer, DueTime, Period100Ns, Dpc);
}

BOOLEAN KeSetTimerEx100Ns(_KTIMER* Timer, LARGE_INTEGER DueTime, int64_t ReqPeriod100Ns, _KDPC* Dpc) {
    if (!Timer) return FALSE;
    auto HostTimer = UcPtr(Timer);
    if (!HostTimer) return FALSE;

    const int64_t Period100Ns = (ReqPeriod100Ns > 0) ? ReqPeriod100Ns : 0LL;
    const LONG LegacyPeriodMs = (Period100Ns > 0)
        ? (LONG)(std::min<int64_t>)(0x7FFFFFFFLL, (std::max<int64_t>)(1LL, Period100Ns / 10000LL))
        : 0;

    EnsureTimerWin32Event(Timer, (HostTimer->Header.Type == 9) ? 1 : 0, false);
    memcpy(&HostTimer->DueTime, &DueTime, sizeof(DueTime));
    HostTimer->Period = LegacyPeriodMs;
    HostTimer->Dpc = Dpc;

    const int64_t ArmInt100Ns = GetVirtualInterruptTime100Ns();
    const int64_t ArmSys100Ns = GetVirtualSystemTime100Ns();
    bool IsSysDeadline = false;
    int64_t Rel100Ns = 0;
    int64_t VirtDeadline100Ns = ArmInt100Ns;
    if (DueTime.QuadPart < 0) {
        Rel100Ns = (DueTime.QuadPart == LLONG_MIN) ? 600000000LL : (0LL - DueTime.QuadPart);
        VirtDeadline100Ns = ArmInt100Ns + Rel100Ns;
    } else {
        IsSysDeadline = true;
        Rel100Ns = (DueTime.QuadPart > ArmSys100Ns) ? (DueTime.QuadPart - ArmSys100Ns) : 0LL;
        VirtDeadline100Ns = DueTime.QuadPart;
    }

    bool WasQueued = false;
    {
        std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
        WasQueued = TimerManager::timer_manager.contains(Timer);
        TimerManager::timer_manager[Timer] = (uint64_t)ArmInt100Ns;
    }
    uint64_t MyGen = 0;
    {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        MyGen = ++gTimerGeneration[(uint64_t)Timer];
        gActiveTimerDeadlines.erase((uint64_t)Timer);
    }
    gTimerWakeCv.notify_all();

    HostTimer->Header.SignalState = 0;
    if (auto hEv = HandleManager::GetHandle((uintptr_t)Timer)) {
        ResetEvent((HANDLE)hEv);
    }

    uint64_t DpcRoutine = 0;
    uint64_t DpcContext = 0;
    uint32_t InitialTargetCpu = 0xFFFFFFFFu;
    if (Dpc) {
        if (auto* HostDpc = UcPtr(Dpc)) {
            DpcRoutine = (uint64_t)HostDpc->DeferredRoutine;
            DpcContext = (uint64_t)HostDpc->DeferredContext;
            InitialTargetCpu = DecodeDpcTargetCpu(HostDpc);
        }
    }

    if (Rel100Ns <= 0 && DpcRoutine == 0 && Period100Ns <= 0 && !IsDebuggerPauseActive()) {
        {
            std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
            TimerManager::timer_manager.erase(Timer);
        }
        HostTimer->Header.SignalState = 1;
        if (auto hEv = HandleManager::GetHandle((uintptr_t)Timer)) {
            SetEvent((HANDLE)hEv);
        }
        return WasQueued ? TRUE : FALSE;
    }

    {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        gActiveTimerDeadlines[(uint64_t)Timer] = ActiveVirtualTimerDeadline{
            MyGen, (uint64_t)Dpc, IsSysDeadline, VirtDeadline100Ns, Period100Ns
        };
    }

    struct TimerFireInfo {
        _KTIMER* Timer;
        _KDPC* Dpc;
        uint64_t DpcRoutine;
        uint64_t DpcContext;
        uint32_t InitialTargetCpu;
        uint64_t Generation;
        bool IsSysDeadline;
        int64_t VirtDeadline100Ns;
        int64_t Period100Ns;
    };
    static auto CheckTimerStillActive = [](uint64_t TimerKey, uint64_t Gen) -> bool {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        auto It = gTimerGeneration.find(TimerKey);
        return (It != gTimerGeneration.end() && It->second == Gen);
    };
    static auto ClearTimerDeadlineIfMatch = [](uint64_t TimerKey, uint64_t Gen) {
        std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
        auto It = gActiveTimerDeadlines.find(TimerKey);
        if (It != gActiveTimerDeadlines.end() && It->second.Generation == Gen) {
            gActiveTimerDeadlines.erase(It);
        }
    };
    static auto UpdatePeriodicDeadlineIfMatch = [](_KTIMER* T, uint64_t Gen, uint64_t DpcUc, int64_t NextIntDeadline100Ns, int64_t Per100Ns) -> bool {
        {
            std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
            auto GenIt = gTimerGeneration.find((uint64_t)T);
            if (GenIt == gTimerGeneration.end() || GenIt->second != Gen)
                return false;
            gActiveTimerDeadlines[(uint64_t)T] = ActiveVirtualTimerDeadline{
                Gen, DpcUc, false, NextIntDeadline100Ns, Per100Ns
            };
        }
        std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
        if (TimerManager::timer_manager.contains(T)) {
            TimerManager::timer_manager[T] = (uint64_t)GetVirtualInterruptTime100Ns();
        }
        return true;
    };
    static auto BeginInFlightTimerDpc = []() {
        std::lock_guard<std::mutex> G(gDpcQueueLock);
        gInFlightDpcCount++;
    };
    static auto EndInFlightTimerDpc = []() {
        {
            std::lock_guard<std::mutex> G(gDpcQueueLock);
            if (gInFlightDpcCount > 0) gInFlightDpcCount--;
        }
        gDpcQueueCv.notify_all();
    };
    static auto RunTimerDpcOnceSeh = [](TimerFireInfo* FI) {
        __try {
            uint64_t SysTime = (uint64_t)GetVirtualSystemTime100Ns();
            uint32_t TargetCpu = FI->InitialTargetCpu;
            uint64_t Routine = FI->DpcRoutine;
            uint64_t Context = FI->DpcContext;
            if (FI->Dpc) {
                if (const auto* LiveDpc = UcPtr(FI->Dpc)) {
                    TargetCpu = DecodeDpcTargetCpu(LiveDpc);
                    if (LiveDpc->DeferredRoutine) {
                        Routine = (uint64_t)LiveDpc->DeferredRoutine;
                        Context = (uint64_t)LiveDpc->DeferredContext;
                    }
                }
            }
            if (Routine) {
                UnicornEmu::InvokeGuestFunction(
                    Routine,
                    (uint64_t)FI->Dpc,
                    Context,
                    SysTime & 0xFFFFFFFFULL,
                    (SysTime >> 32) & 0xFFFFFFFFULL,
                    4,
                    nullptr,
                    2 /* DISPATCH_LEVEL */,
                    TargetCpu,
                    0x40000ULL);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Logger::Log("{RED}Timer DPC exception 0x%08x{RESET}\n", GetExceptionCode());
        }
    };
    static auto MarkOneShotTimerExpired = [](_KTIMER* T, uint64_t Gen) -> bool {
        {
            std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
            auto It = gTimerGeneration.find((uint64_t)T);
            if (It == gTimerGeneration.end() || It->second != Gen)
                return false;
            gActiveTimerDeadlines.erase((uint64_t)T);
        }
        std::lock_guard<std::mutex> Guard(TimerManager::TimerLock);
        TimerManager::timer_manager.erase(T);
        return true;
    };
    static auto FinishTimerThread = []() {
        {
            std::lock_guard<std::mutex> G(gDpcQueueLock);
            if (gInFlightTimerThreads > 0) gInFlightTimerThreads--;
        }
        gDpcQueueCv.notify_all();
    };

    auto* Info = new TimerFireInfo{
        Timer, Dpc, DpcRoutine, DpcContext, InitialTargetCpu, MyGen,
        IsSysDeadline, VirtDeadline100Ns, Period100Ns
    };
    {
        std::lock_guard<std::mutex> G(gDpcQueueLock);
        gInFlightTimerThreads++;
    }
    HANDLE hThread = CreateThread(nullptr, 0, [](LPVOID Param) -> DWORD {
        auto* FI = (TimerFireInfo*)Param;
        const uint64_t TimerKey = (uint64_t)FI->Timer;

        while (!KevlarGlobal::StopRequested) {
            bool Cancelled = false;
            bool CurIsSys = FI->IsSysDeadline;
            int64_t CurVirtDeadline = FI->VirtDeadline100Ns;
            while (!KevlarGlobal::StopRequested) {
                std::unique_lock<std::mutex> WLock(gTimerStateLock);
                auto GenIt = gTimerGeneration.find(TimerKey);
                if (GenIt == gTimerGeneration.end() || GenIt->second != FI->Generation) {
                    Cancelled = true;
                    break;
                }
                auto DlIt = gActiveTimerDeadlines.find(TimerKey);
                if (DlIt != gActiveTimerDeadlines.end() && DlIt->second.Generation == FI->Generation) {
                    CurIsSys = DlIt->second.IsSystemTimeDeadline;
                    CurVirtDeadline = DlIt->second.VirtDeadline100Ns;
                }
                if (!IsDebuggerPauseActive() && HasVirtualDeadlinePassed(CurIsSys, CurVirtDeadline)) {
                    break;
                }
                gTimerWakeCv.wait_for(WLock, std::chrono::milliseconds(10));
            }

            if (Cancelled || KevlarGlobal::StopRequested || !CheckTimerStillActive(TimerKey, FI->Generation)) {
                break;
            }

            const bool HasDpc = (FI->DpcRoutine != 0);
            if (HasDpc) {
                BeginInFlightTimerDpc();
            }

            if (FI->Period100Ns <= 0) {
                if (!MarkOneShotTimerExpired(FI->Timer, FI->Generation)) {
                    if (HasDpc) EndInFlightTimerDpc();
                    break;
                }
            } else {
                int64_t NowInt = GetVirtualInterruptTime100Ns();
                int64_t BaseInt = CurIsSys ? NowInt : CurVirtDeadline;
                int64_t NextIntDeadline = (std::max)(BaseInt + FI->Period100Ns, NowInt + FI->Period100Ns);
                if (!UpdatePeriodicDeadlineIfMatch(FI->Timer, FI->Generation, (uint64_t)FI->Dpc, NextIntDeadline, FI->Period100Ns)) {
                    if (HasDpc) EndInFlightTimerDpc();
                    break;
                }
                CurIsSys = false;
                CurVirtDeadline = NextIntDeadline;
            }

            if (auto* HostT = UcPtr(FI->Timer)) {
                HostT->Header.SignalState = 1;
            }
            if (auto hEv = HandleManager::GetHandle((uintptr_t)FI->Timer)) {
                SetEvent((HANDLE)hEv);
            }
            if (HasDpc) {
                Logger::Log("{CYN}\tTimer DPC fired: timer=%p routine=0x%llx ctx=0x%llx{RESET}\n",
                    FI->Timer, FI->DpcRoutine, FI->DpcContext);
                RunTimerDpcOnceSeh(FI);
                EndInFlightTimerDpc();
            } else {
                gDpcQueueCv.notify_all();
            }

            if (FI->Period100Ns <= 0) {
                break;
            }
        }

        if (!KevlarGlobal::StopRequested) {
            ClearTimerDeadlineIfMatch(TimerKey, FI->Generation);
        }
        FinishTimerThread();
        delete FI;
        return 0;
    }, Info, 0, nullptr);
    if (!hThread) {
        ClearTimerDeadlineIfMatch((uint64_t)Timer, MyGen);
        FinishTimerThread();
        delete Info;
    } else {
        CloseHandle(hThread);
    }

    return WasQueued ? TRUE : FALSE;
}

void KeExportTimerSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> GenGuard(gTimerStateLock);
    char Buf[256] = {};
    for (const auto& [TimerUc, Dl] : gActiveTimerDeadlines) {
        auto GenIt = gTimerGeneration.find(TimerUc);
        if (GenIt == gTimerGeneration.end() || GenIt->second != Dl.Generation)
            continue;
        snprintf(Buf, sizeof(Buf), "ktimer\t0x%llx\t0x%llx\t%u\t%lld\t%lld\n",
            (unsigned long long)TimerUc,
            (unsigned long long)Dl.DpcUc,
            Dl.IsSystemTimeDeadline ? 1u : 0u,
            (long long)Dl.VirtDeadline100Ns,
            (long long)Dl.Period100Ns);
        Out << Buf;
    }
}

void KeImportTimerSnapshotRow(uint64_t TimerUc, uint64_t DpcUc, uint32_t IsSysTime, int64_t VirtDeadline100Ns, int64_t Period100Ns) {
    if (!TimerUc) return;
    LARGE_INTEGER Due{};
    if (IsSysTime != 0) {
        Due.QuadPart = VirtDeadline100Ns;
    } else {
        int64_t Rem = VirtDeadline100Ns - GetVirtualInterruptTime100Ns();
        Due.QuadPart = -(Rem > 1LL ? Rem : 1LL);
    }
    KeSetTimerEx100Ns((_KTIMER*)TimerUc, Due, Period100Ns, (_KDPC*)DpcUc);
}
