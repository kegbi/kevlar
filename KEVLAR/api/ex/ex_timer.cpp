#include "include/common.h"
#include "ex_misc.h"
#include "api/ke/ke_timer.h"
#include "core/exec/timing_spoof.h"
#include "host/config/kevlar_telemetry.h"
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <ostream>
#include <unordered_map>

namespace {

constexpr uint32_t kExTimerMagic = 0x524D5458u; // 'XTMR'
constexpr ULONG kExTimerHighResolution = 0x00000004u;
constexpr ULONG kExTimerNoWake         = 0x00000008u;
constexpr ULONG kExTimerNotification   = 0x80000000u;
constexpr ULONG kExTimerValidAttrMask  = kExTimerHighResolution | kExTimerNoWake | kExTimerNotification;

#pragma pack(push, 8)
struct KevlarGuestExTimer {
    _KTIMER KTimer;         // +0x00: waitable dispatcher object (Type 8 = Notification, Type 9 = Synchronization)
    _KDPC InternalDpc;      // embedded DPC targeting ExpTimerDpcSentinel
    uint64_t CallbackUc;    // PEXT_CALLBACK: VOID NTAPI fn(PEX_TIMER Timer, PVOID CallbackContext)
    uint64_t ContextUc;
    ULONG Attributes;
    uint32_t Magic;
};

struct KevlarExtSetParameters {
    ULONG Version;
    ULONG Reserved;
    LONGLONG NoWakeTolerance;
};
static_assert(sizeof(KevlarExtSetParameters) == 0x10, "EXT_SET_PARAMETERS x64 size");

struct KevlarExtDeleteParameters {
    ULONG Version;
    ULONG Reserved;
    uint64_t DeleteCallbackUc; // PEXT_DELETE_CALLBACK: VOID NTAPI fn(PVOID Context)
    uint64_t DeleteContextUc;
};
static_assert(sizeof(KevlarExtDeleteParameters) == 0x18, "EXT_DELETE_PARAMETERS x64 size");
#pragma pack(pop)

struct ExTimerHostState {
    uint64_t TimerUc = 0;
    uint64_t CallbackUc = 0;
    uint64_t ContextUc = 0;
    ULONG Attributes = 0;
    uint32_t ActiveCallbacks = 0;
    bool Deleting = false;
};

std::mutex gExTimerLock;
std::condition_variable gExTimerCv;
std::unordered_map<uint64_t, ExTimerHostState> gExTimers;

uc_engine* GetActiveExTimerEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

uint64_t NTAPI ExpTimerDpcSentinel(uint64_t DpcUc, uint64_t DeferredContextUc, uint64_t SysArg1, uint64_t SysArg2) {
    (void)DpcUc; (void)SysArg1; (void)SysArg2;
    const uint64_t TimerUc = DeferredContextUc;
    uint64_t CbUc = 0;
    uint64_t CtxUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        auto It = gExTimers.find(TimerUc);
        if (It == gExTimers.end() || It->second.Deleting || It->second.CallbackUc == 0) {
            return 0;
        }
        CbUc = It->second.CallbackUc;
        CtxUc = It->second.ContextUc;
        It->second.ActiveCallbacks++;
    }

    UnicornEmu::InvokeGuestFunction(CbUc, TimerUc, CtxUc, 0, 0, 2, nullptr, 2u /* DISPATCH_LEVEL */);

    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        auto It = gExTimers.find(TimerUc);
        if (It != gExTimers.end() && It->second.ActiveCallbacks > 0) {
            It->second.ActiveCallbacks--;
        }
    }
    gExTimerCv.notify_all();
    return 0;
}

uint64_t GetExpTimerDpcSentinel() {
    static uint64_t sSentinel = 0;
    if (!sSentinel) {
        sSentinel = UnicornEmu::AllocateSentinel("ExpTimerDpcRoutine", (PVOID)ExpTimerDpcSentinel);
    }
    return sSentinel;
}

} // namespace

PVOID h_ExAllocateTimer(PVOID Callback, PVOID CallbackContext, ULONG Attributes) {
    if ((Attributes & ~kExTimerValidAttrMask) != 0 ||
        (Attributes & (kExTimerHighResolution | kExTimerNoWake)) == (kExTimerHighResolution | kExTimerNoWake)) {
        Logger::Log("{YEL}\tExAllocateTimer: invalid Attributes=0x%08x -> NULL{RESET}\n", Attributes);
        return nullptr;
    }

    uc_engine* Uc = GetActiveExTimerEngine();
    if (!Uc)
        return nullptr;

    uint64_t TimerUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(KevlarGuestExTimer), 'mTxE');
    auto* HostEx = TimerUc ? (KevlarGuestExTimer*)UnicornMem::UcToHost(TimerUc) : nullptr;
    if (!TimerUc || !HostEx)
        return nullptr;

    memset(HostEx, 0, sizeof(*HostEx));
    const uint32_t TimerType = (Attributes & kExTimerNotification) ? 0u /*NotificationTimer*/ : 1u /*SynchronizationTimer*/;
    h_KeInitializeTimerEx((_KTIMER*)TimerUc, TimerType);

    if (Callback != nullptr) {
        const uint64_t DpcUc = TimerUc + offsetof(KevlarGuestExTimer, InternalDpc);
        h_KeInitializeDpc((PVOID)DpcUc, (PVOID)GetExpTimerDpcSentinel(), (PVOID)TimerUc);
    }
    HostEx->CallbackUc = (uint64_t)Callback;
    HostEx->ContextUc = (uint64_t)CallbackContext;
    HostEx->Attributes = Attributes;
    HostEx->Magic = kExTimerMagic;

    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        ExTimerHostState St{};
        St.TimerUc = TimerUc;
        St.CallbackUc = (uint64_t)Callback;
        St.ContextUc = (uint64_t)CallbackContext;
        St.Attributes = Attributes;
        gExTimers[TimerUc] = St;
    }

    Logger::Log("{GRN}\tExAllocateTimer: cb=%p ctx=%p attr=0x%08x -> 0x%llx{RESET}\n",
        Callback, CallbackContext, Attributes, TimerUc);
    return (PVOID)TimerUc;
}

BOOLEAN h_ExSetTimer(PVOID Timer, LONGLONG DueTime, LONGLONG Period, PVOID Parameters) {
    if (!Timer || Period < 0)
        return FALSE;

    const uint64_t TimerUc = (uint64_t)Timer;
    auto* HostEx = (KevlarGuestExTimer*)UnicornMem::UcToHost(TimerUc);
    if (!HostEx || HostEx->Magic != kExTimerMagic)
        return FALSE;

    // WDK / ntoskrnl!ExSetTimer: high-resolution ExTimers require a relative DueTime (<= 0).
    if ((HostEx->Attributes & kExTimerHighResolution) != 0 && DueTime > 0) {
        Logger::Log("{YEL}\tExSetTimer: high-resolution timer rejected positive absolute DueTime=%lld{RESET}\n",
            (long long)DueTime);
        return FALSE;
    }

    if (Parameters) {
        const auto* HostParams = (const KevlarExtSetParameters*)UcPtr((KevlarExtSetParameters*)Parameters);
        // WDK: EX_TIMER_UNLIMITED_TOLERANCE == -1LL; non-zero NoWakeTolerance requires EX_TIMER_NO_WAKE.
        if (!HostParams || HostParams->Version != 0 || HostParams->Reserved != 0 ||
            HostParams->NoWakeTolerance < -1LL ||
            (HostParams->NoWakeTolerance != 0 && (HostEx->Attributes & kExTimerNoWake) == 0)) {
            Logger::Log("{YEL}\tExSetTimer: invalid EXT_SET_PARAMETERS at %p{RESET}\n", Parameters);
            return FALSE;
        }
    }

    bool HasCallback = false;
    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        auto It = gExTimers.find(TimerUc);
        if (It == gExTimers.end() || It->second.Deleting)
            return FALSE;
        HasCallback = (It->second.CallbackUc != 0);
    }

    LARGE_INTEGER LiDue{};
    LiDue.QuadPart = DueTime;
    _KDPC* DpcPtr = HasCallback ? (_KDPC*)(TimerUc + offsetof(KevlarGuestExTimer, InternalDpc)) : nullptr;
    BOOLEAN WasQueued = KeSetTimerEx100Ns((_KTIMER*)TimerUc, LiDue, (int64_t)Period, DpcPtr);

    Logger::Log("{CYN}\tExSetTimer: timer=0x%llx due=%lld period100ns=%lld -> wasQueued=%u{RESET}\n",
        TimerUc, (long long)DueTime, (long long)Period, (unsigned)WasQueued);
    return WasQueued;
}

BOOLEAN h_ExCancelTimer(PVOID Timer, PVOID Parameters) {
    if (!Timer || Parameters != nullptr)
        return FALSE;

    const uint64_t TimerUc = (uint64_t)Timer;
    auto* HostEx = (KevlarGuestExTimer*)UnicornMem::UcToHost(TimerUc);
    if (!HostEx || HostEx->Magic != kExTimerMagic)
        return FALSE;

    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        auto It = gExTimers.find(TimerUc);
        if (It == gExTimers.end() || It->second.Deleting)
            return FALSE;
    }

    BOOLEAN Cancelled = h_KeCancelTimer((_KTIMER*)TimerUc);
    Logger::Log("{CYN}\tExCancelTimer: timer=0x%llx -> cancelled=%u{RESET}\n", TimerUc, (unsigned)Cancelled);
    return Cancelled;
}

BOOLEAN h_ExDeleteTimer(PVOID Timer, BOOLEAN Cancel, BOOLEAN Wait, PVOID Parameters) {
    // WDK / ntoskrnl!ExpDeleteTimer: Wait == TRUE is illegal unless Cancel == TRUE.
    if (!Timer || (Wait != FALSE && Cancel == FALSE))
        return FALSE;

    uint64_t DelCbUc = 0;
    uint64_t DelCtxUc = 0;
    if (Parameters) {
        const auto* HostDel = (const KevlarExtDeleteParameters*)UcPtr((KevlarExtDeleteParameters*)Parameters);
        if (!HostDel || HostDel->Version != 0 || HostDel->Reserved != 0)
            return FALSE;
        DelCbUc = HostDel->DeleteCallbackUc;
        DelCtxUc = HostDel->DeleteContextUc;
    }

    const uint64_t TimerUc = (uint64_t)Timer;
    {
        std::unique_lock<std::mutex> Lock(gExTimerLock);
        auto It = gExTimers.find(TimerUc);
        if (It == gExTimers.end() || It->second.Deleting)
            return FALSE;
        It->second.Deleting = true;
    }

    const BOOLEAN WasCancelled = (Cancel != FALSE) ? h_KeCancelTimer((_KTIMER*)TimerUc) : FALSE;

    if (Wait) {
        std::unique_lock<std::mutex> Lock(gExTimerLock);
        for (int Step = 0; Step < 200 && !KevlarGlobal::StopRequested; ++Step) {
            auto It = gExTimers.find(TimerUc);
            if (It == gExTimers.end() || It->second.ActiveCallbacks == 0)
                break;
            gExTimerCv.wait_for(Lock, std::chrono::milliseconds(10));
        }
    }

    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        gExTimers.erase(TimerUc);
    }

    if (DelCbUc != 0) {
        uint8_t CurIrql = UnicornEmu::GetEngineIrql(GetActiveExTimerEngine());
        UnicornEmu::InvokeGuestFunction(DelCbUc, DelCtxUc, 0, 0, 0, 1, nullptr, CurIrql);
    }

    KeDestroyTimerWin32Event((_KTIMER*)TimerUc);
    if (auto* HostEx = (KevlarGuestExTimer*)UnicornMem::UcToHost(TimerUc)) {
        HostEx->Magic = 0;
    }
    if (UnicornMem::IsTracked(TimerUc)) {
        UnicornMem::FreePool(GetActiveExTimerEngine(), TimerUc);
    }

    Logger::Log("{CYN}\tExDeleteTimer: timer=0x%llx cancel=%u wait=%u delCb=0x%llx -> wasCancelled=%u{RESET}\n",
        TimerUc, (unsigned)Cancel, (unsigned)Wait, DelCbUc, (unsigned)WasCancelled);
    return WasCancelled;
}

ULONG h_ExSetTimerResolution(ULONG DesiredTime, BOOLEAN SetResolution) {
    ULONG Cur = (ULONG)SetVirtualTimerResolution100Ns(DesiredTime, SetResolution != FALSE);
    Logger::Log("{CYN}\tExSetTimerResolution: desired=%u set=%u -> %u{RESET}\n",
        DesiredTime, (unsigned)SetResolution, Cur);
    return Cur;
}

void h_ExQueryTimerResolution(PULONG MaximumTime, PULONG MinimumTime, PULONG CurrentTime) {
    if (MaximumTime) {
        if (auto* P = UcPtr(MaximumTime)) *P = 156250u;
    }
    if (MinimumTime) {
        if (auto* P = UcPtr(MinimumTime)) *P = 5000u;
    }
    if (CurrentTime) {
        if (auto* P = UcPtr(CurrentTime)) *P = GetVirtualTimerResolution100Ns();
    }
}

NTSTATUS h_ZwSetTimerResolution(ULONG DesiredResolution, BOOLEAN SetResolution, PULONG CurrentResolution) {
    ULONG Cur = h_ExSetTimerResolution(DesiredResolution, SetResolution);
    if (CurrentResolution) {
        if (auto* P = UcPtr(CurrentResolution)) *P = Cur;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwQueryTimerResolution(PULONG MaximumResolution, PULONG MinimumResolution, PULONG CurrentResolution) {
    if (!MaximumResolution || !MinimumResolution || !CurrentResolution)
        return STATUS_INVALID_PARAMETER;
    h_ExQueryTimerResolution(MaximumResolution, MinimumResolution, CurrentResolution);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwQuerySystemTime(PLARGE_INTEGER SystemTime) {
    auto* HostTime = SystemTime ? UcPtr(SystemTime) : nullptr;
    if (!HostTime)
        return (NTSTATUS)0xC0000005L;
    HostTime->QuadPart = GetVirtualSystemTime100Ns();
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwSetSystemTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER PreviousTime) {
    auto* HostNew = SystemTime ? UcPtr(SystemTime) : nullptr;
    if (!HostNew || HostNew->QuadPart <= 0)
        return STATUS_INVALID_PARAMETER;
    int64_t PrevSys = 0;
    SetVirtualSystemTime100Ns(HostNew->QuadPart, &PrevSys);
    if (PreviousTime) {
        if (auto* HostPrev = UcPtr(PreviousTime)) {
            HostPrev->QuadPart = PrevSys;
        }
    }
    ExFireNamedSystemCallback(L"\\callback\\setsystemtime", nullptr, nullptr);
    KevlarTelemetry::RecordCallback("SetSystemTime", (uint64_t)HostNew->QuadPart, (uint64_t)PrevSys, "executed");
    Logger::Log("{GRN}\tZwSetSystemTime: hermetic virtual clock %lld -> %lld{RESET}\n",
        (long long)PrevSys, (long long)HostNew->QuadPart);
    return STATUS_SUCCESS;
}

void ExResetTimerSubsystem() {
    std::vector<uint64_t> ActiveTimers;
    {
        std::lock_guard<std::mutex> Guard(gExTimerLock);
        ActiveTimers.reserve(gExTimers.size());
        for (const auto& [TimerUc, St] : gExTimers) {
            (void)St;
            ActiveTimers.push_back(TimerUc);
        }
        gExTimers.clear();
    }
    for (uint64_t TimerUc : ActiveTimers) {
        KeDestroyTimerWin32Event((_KTIMER*)TimerUc);
    }
}

void ExExportTimerSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gExTimerLock);
    char Buf[192] = {};
    for (const auto& [TimerUc, St] : gExTimers) {
        if (St.Deleting) continue;
        snprintf(Buf, sizeof(Buf), "ex_timer\t0x%llx\t0x%llx\t0x%llx\t0x%x\n",
            (unsigned long long)TimerUc,
            (unsigned long long)St.CallbackUc,
            (unsigned long long)St.ContextUc,
            (unsigned)St.Attributes);
        Out << Buf;
    }
}

void ExImportTimerSnapshotRow(uint64_t TimerUc, uint64_t CallbackUc, uint64_t ContextUc, uint32_t Attributes) {
    if (!TimerUc) return;
    if (CallbackUc != 0) {
        if (auto* HostEx = (KevlarGuestExTimer*)UnicornMem::UcToHost(TimerUc)) {
            HostEx->InternalDpc.DeferredRoutine = (decltype(HostEx->InternalDpc.DeferredRoutine))GetExpTimerDpcSentinel();
            HostEx->InternalDpc.DeferredContext = (PVOID)TimerUc;
        }
    }
    std::lock_guard<std::mutex> Guard(gExTimerLock);
    ExTimerHostState St{};
    St.TimerUc = TimerUc;
    St.CallbackUc = CallbackUc;
    St.ContextUc = ContextUc;
    St.Attributes = Attributes;
    gExTimers[TimerUc] = St;
}
