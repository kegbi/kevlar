#include "include/common.h"
#include "ke_sync.h"
#include "ke_misc.h"
#include "api/rtl/crt_string.h"
#include "core/memory/guest_page_tables.h"
#include "host/config/kevlar_telemetry.h"
#include <condition_variable>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace {
#pragma pack(push, 8)
struct KevlarGuestKMutant {
    _DISPATCHER_HEADER Header;      // +0x00 (0x18)
    _LIST_ENTRY MutantListEntry;    // +0x18 (0x10)
    uint64_t OwnerThread;           // +0x28
    uint8_t Abandoned;              // +0x30
    uint8_t ApcDisable;             // +0x31
    uint8_t Reserved[6];            // +0x32
};
#pragma pack(pop)
static_assert(sizeof(KevlarGuestKMutant) == 0x38, "x64 _KMUTANT size");

struct NonRecursiveGuardedState {
    bool Locked = false;
    uint64_t OwnerThreadUc = 0;
};

std::mutex gGuardedMutexLock;
std::condition_variable gGuardedMutexCv;
std::unordered_map<uint64_t, NonRecursiveGuardedState> gGuardedMutexTable;
std::unordered_set<uint64_t> gKnownMutantVas;

bool AcquireGuardedNonRecursive(uint64_t Key, _KGUARDED_MUTEX* HostGm, bool TryOnly) {
    const uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    auto* CurCtx = UnicornThread::GetCurrent();
    auto ShouldAbort = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
    };

    std::unique_lock<std::mutex> Lk(gGuardedMutexLock);
    auto& St = gGuardedMutexTable[Key];
    if (St.Locked) {
        if (TryOnly) {
            return false;
        }
        if (HostGm) {
            HostGm->Contention++;
        }
        while (St.Locked && !ShouldAbort()) {
            gGuardedMutexCv.wait_for(Lk, std::chrono::milliseconds(25));
        }
        if (St.Locked) {
            return false;
        }
    }
    St.Locked = true;
    St.OwnerThreadUc = CurTid;
    if (HostGm) {
        HostGm->Owner = (_KTHREAD*)CurTid;
        HostGm->Count = 0;
        if (auto* Eth = UnicornThread::GetCurrentEthread()) {
            HostGm->SpecialApcDisable = Eth->Tcb.SpecialApcDisable;
        }
    }
    return true;
}

void ReleaseGuardedNonRecursive(uint64_t Key, _KGUARDED_MUTEX* HostGm) {
    {
        std::lock_guard<std::mutex> Lk(gGuardedMutexLock);
        auto It = gGuardedMutexTable.find(Key);
        if (It != gGuardedMutexTable.end()) {
            It->second.Locked = false;
            It->second.OwnerThreadUc = 0;
        }
        if (HostGm) {
            HostGm->Owner = nullptr;
            HostGm->Count = 1;
        }
    }
    gGuardedMutexCv.notify_one();
}

void ReplaceSyncObjectWin32Handle(uintptr_t Key, HANDLE NewHandle) {
    if (!NewHandle) return;
    HANDLE OldHandle = nullptr;
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        auto It = MutexManager::mutex_manager.find(Key);
        if (It != MutexManager::mutex_manager.end() && It->second != 0 && (HANDLE)It->second != NewHandle) {
            OldHandle = (HANDLE)It->second;
        }
        MutexManager::mutex_manager[Key] = (uint64_t)NewHandle;
    }
    HandleManager::SetMap(Key, (uintptr_t)NewHandle);
    if (OldHandle) {
        HandleManager::UnregisterOwnedHostHandle(OldHandle);
        CloseHandle(OldHandle);
    }
}

void InitializeMutantCommon(PVOID Mutant, BOOLEAN InitialOwner, uint8_t ApcDisable) {
    if (!Mutant) return;
    const uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    if (auto* HostMut = UcPtr((KevlarGuestKMutant*)Mutant)) {
        memset(HostMut, 0, sizeof(KevlarGuestKMutant));
        HostMut->Header.Type = 2; // MutantObject
        HostMut->Header.Size = (UCHAR)(sizeof(KevlarGuestKMutant) / 4);
        HostMut->Header.SignalState = InitialOwner ? 0 : 1;
        uint64_t WlhUcAddr = (uint64_t)Mutant + offsetof(KevlarGuestKMutant, Header.WaitListHead);
        HostMut->Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
        HostMut->Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
        uint64_t MleUcAddr = (uint64_t)Mutant + offsetof(KevlarGuestKMutant, MutantListEntry);
        HostMut->MutantListEntry.Flink = (PLIST_ENTRY)MleUcAddr;
        HostMut->MutantListEntry.Blink = (PLIST_ENTRY)MleUcAddr;
        HostMut->OwnerThread = InitialOwner ? CurTid : 0ULL;
        HostMut->Abandoned = 0;
        HostMut->ApcDisable = ApcDisable;
        if (InitialOwner && ApcDisable) {
            if (auto* Eth = UnicornThread::GetCurrentEthread()) {
                Eth->Tcb.KernelApcDisable--;
            }
        }
    }

    HANDLE HostMutex = CreateMutexW(NULL, InitialOwner ? TRUE : FALSE, NULL);
    if (HostMutex) HandleManager::RegisterOwnedHostHandle(HostMutex);
    ReplaceSyncObjectWin32Handle((uintptr_t)Mutant, HostMutex);
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        gKnownMutantVas.insert((uint64_t)Mutant);
    }
}
} // namespace

UCHAR h_KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock) {
    UCHAR OldIrql = (UCHAR)h_KfRaiseIrql(2);
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) {
        while (!KevlarGlobal::StopRequested && _InterlockedCompareExchange64((volatile LONG64*)HostLock, 1, 0) != 0)
            _mm_pause();
    }
    return OldIrql;
}

void h_KeReleaseSpinLock(PKSPIN_LOCK SpinLock, UCHAR NewIrql) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) _InterlockedExchange64((volatile LONG64*)HostLock, 0);
    h_KeLowerIrql(NewIrql);
}

void h_KeInitializeSpinLock(PKSPIN_LOCK SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) *HostLock = 0;
}

UCHAR h_KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) {
        while (!KevlarGlobal::StopRequested && _InterlockedCompareExchange64((volatile LONG64*)HostLock, 1, 0) != 0)
            _mm_pause();
    }
    return 2;
}

void h_KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) _InterlockedExchange64((volatile LONG64*)HostLock, 0);
}

BOOLEAN h_KeTestSpinLock(PKSPIN_LOCK SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return TRUE;
    return (*((const volatile LONG64*)HostLock) == 0) ? TRUE : FALSE;
}

BOOLEAN h_KeTryToAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return TRUE;
    return (_InterlockedCompareExchange64((volatile LONG64*)HostLock, 1, 0) == 0) ? TRUE : FALSE;
}

#pragma pack(push, 8)
struct KevlarLockQueueHandle {
    uint64_t Next;
    uint64_t Lock;
    uint8_t OldIrql;
};
#pragma pack(pop)

void h_KeAcquireInStackQueuedSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock, PVOID LockHandle) {
    if (LockHandle) {
        if (auto* HostQh = (KevlarLockQueueHandle*)UcPtr((uint8_t*)LockHandle)) {
            HostQh->Next = 0;
            HostQh->Lock = (uint64_t)SpinLock;
            HostQh->OldIrql = 2;
        }
    }
    if (SpinLock) {
        h_KeAcquireSpinLockAtDpcLevel(SpinLock);
    }
}

void h_KeAcquireInStackQueuedSpinLock(PKSPIN_LOCK SpinLock, PVOID LockHandle) {
    UCHAR OldIrql = SpinLock ? h_KeAcquireSpinLockRaiseToDpc(SpinLock) : (UCHAR)h_KfRaiseIrql(2);
    if (LockHandle) {
        if (auto* HostQh = (KevlarLockQueueHandle*)UcPtr((uint8_t*)LockHandle)) {
            HostQh->Next = 0;
            HostQh->Lock = (uint64_t)SpinLock;
            HostQh->OldIrql = OldIrql;
        }
    }
}

void h_KeReleaseInStackQueuedSpinLockFromDpcLevel(PVOID LockHandle) {
    if (!LockHandle) return;
    auto* HostQh = (KevlarLockQueueHandle*)UcPtr((uint8_t*)LockHandle);
    if (!HostQh) return;
    uint64_t LockPtr = HostQh->Lock & ~7ULL;
    if (LockPtr) {
        h_KeReleaseSpinLockFromDpcLevel((PKSPIN_LOCK)LockPtr);
    }
    HostQh->Next = 0;
    HostQh->Lock = 0;
}

void h_KeReleaseInStackQueuedSpinLock(PVOID LockHandle) {
    if (!LockHandle) return;
    auto* HostQh = (KevlarLockQueueHandle*)UcPtr((uint8_t*)LockHandle);
    if (!HostQh) return;
    UCHAR OldIrql = HostQh->OldIrql;
    h_KeReleaseInStackQueuedSpinLockFromDpcLevel(LockHandle);
    h_KeLowerIrql(OldIrql);
}

namespace {
constexpr size_t kMaxQueuedSpinLocks = 64u;
std::mutex gQueuedSpinLockStateMu;
bool gQueuedSpinLockHeld[kMaxQueuedSpinLocks] = {};
} // namespace

UCHAR h_KeAcquireQueuedSpinLock(ULONG Number) {
    UCHAR OldIrql = (UCHAR)h_KfRaiseIrql(2);
    if (Number < kMaxQueuedSpinLocks) {
        std::lock_guard<std::mutex> Lk(gQueuedSpinLockStateMu);
        gQueuedSpinLockHeld[Number] = true;
    }
    return OldIrql;
}

void h_KeReleaseQueuedSpinLock(ULONG Number, UCHAR OldIrql) {
    if (Number < kMaxQueuedSpinLocks) {
        std::lock_guard<std::mutex> Lk(gQueuedSpinLockStateMu);
        gQueuedSpinLockHeld[Number] = false;
    }
    h_KeLowerIrql(OldIrql);
}

BOOLEAN h_KeTryToAcquireQueuedSpinLock(ULONG Number, UCHAR* OldIrql) {
    UCHAR PrevIrql = (UCHAR)h_KfRaiseIrql(2);
    if (OldIrql) {
        if (auto* HostIrql = UcPtr(OldIrql)) {
            *HostIrql = PrevIrql;
        }
    }
    if (Number < kMaxQueuedSpinLocks) {
        std::lock_guard<std::mutex> Lk(gQueuedSpinLockStateMu);
        if (gQueuedSpinLockHeld[Number]) {
            h_KeLowerIrql(PrevIrql);
            return FALSE;
        }
        gQueuedSpinLockHeld[Number] = true;
    }
    return TRUE;
}

void h_KeInitializeMutex(PVOID Mutex, ULONG Level) {
    Logger::Log("{MAG}\tKeInitializeMutex: mutex=%p level=%u{RESET}\n", Mutex, Level);
    InitializeMutantCommon(Mutex, FALSE, 1u);
}

void h_KeInitializeMutant(PVOID Mutant, BOOLEAN InitialOwner) {
    Logger::Log("{MAG}\tKeInitializeMutant: mutant=%p initOwner=%u{RESET}\n", Mutant, (unsigned)InitialOwner);
    InitializeMutantCommon(Mutant, InitialOwner, 0u);
}

LONG h_KeReleaseMutant(PVOID Mutant, LONG Increment, BOOLEAN Abandoned, BOOLEAN Wait) {
    (void)Increment; (void)Wait;
    if (!Mutant) return 0;
    const uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    HANDLE HostMutex = nullptr;
    LONG PreviousState = 0;
    uint32_t RaiseCode = 0;
    bool ShouldCheckApcs = false;
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        auto It = MutexManager::mutex_manager.find((uintptr_t)Mutant);
        if (It != MutexManager::mutex_manager.end()) {
            HostMutex = (HANDLE)It->second;
        }
        if (auto* HostMut = UcPtr((KevlarGuestKMutant*)Mutant)) {
            PreviousState = HostMut->Header.SignalState;
            if (Abandoned) {
                if (PreviousState <= 0 && HostMut->OwnerThread == CurTid && HostMut->ApcDisable) {
                    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
                        if (Eth->Tcb.KernelApcDisable < 0 && ++Eth->Tcb.KernelApcDisable == 0) {
                            ShouldCheckApcs = true;
                        }
                    }
                }
                HostMut->Header.SignalState = 1;
                HostMut->OwnerThread = 0;
                HostMut->Abandoned = 1;
            } else {
                if (PreviousState > 0 || HostMut->OwnerThread != CurTid) {
                    RaiseCode = (HostMut->Abandoned & 1u) ? 0x00000080u /*STATUS_ABANDONED*/ : 0xC0000046u /*STATUS_MUTANT_NOT_OWNED*/;
                } else {
                    LONG NewState = PreviousState + 1;
                    HostMut->Header.SignalState = NewState;
                    HostMut->Abandoned = 0;
                    if (NewState == 1) {
                        HostMut->OwnerThread = 0;
                        if (HostMut->ApcDisable) {
                            if (auto* Eth = UnicornThread::GetCurrentEthread()) {
                                if (Eth->Tcb.KernelApcDisable < 0 && ++Eth->Tcb.KernelApcDisable == 0) {
                                    ShouldCheckApcs = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if (RaiseCode != 0) {
        RaiseGuestExceptionFromHook(RaiseCode, 0);
        return PreviousState;
    }
    if (HostMutex) {
        if (Abandoned) {
            while (ReleaseMutex(HostMutex)) {}
        } else {
            ReleaseMutex(HostMutex);
        }
    }
    if (ShouldCheckApcs) {
        KeDeliverPendingApcsForCurrentThread();
    }
    return PreviousState;
}

LONG h_KeReleaseMutex(PVOID Mutex, BOOLEAN Wait) {
    Logger::Log("{MAG}\tKeReleaseMutex: mutex=%p wait=%u{RESET}\n", Mutex, Wait);
    return h_KeReleaseMutant(Mutex, 1, FALSE, Wait);
}

LONG h_KeReadStateMutex(PVOID Mutex) {
    if (!Mutex) return 0;
    const auto* HostMut = UcPtr((const _DISPATCHER_HEADER*)Mutex);
    return HostMut ? HostMut->SignalState : 0;
}

void h_KeInitializeGuardedMutex(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return;
    if (auto* HostMutex = UcPtr(Mutex)) {
        memset(HostMutex, 0, sizeof(_KGUARDED_MUTEX));
        HostMutex->Owner = nullptr;
        HostMutex->Count = 1;
        HostMutex->Contention = 0;
        HostMutex->Gate.Header.Type = 1;
        HostMutex->Gate.Header.Size = 6;
        HostMutex->Gate.Header.Signalling = 0;
        HostMutex->Gate.Header.SignalState = 0;
        uint64_t GateWlhUcAddr = (uint64_t)Mutex + offsetof(_KGUARDED_MUTEX, Gate.Header.WaitListHead);
        HostMutex->Gate.Header.WaitListHead.Flink = (PLIST_ENTRY)GateWlhUcAddr;
        HostMutex->Gate.Header.WaitListHead.Blink = (PLIST_ENTRY)GateWlhUcAddr;
    }
    {
        std::lock_guard<std::mutex> Lk(gGuardedMutexLock);
        gGuardedMutexTable[(uint64_t)Mutex] = NonRecursiveGuardedState{};
    }
    gGuardedMutexCv.notify_all();
}

void h_KeAcquireGuardedMutex(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return;
    h_KeEnterGuardedRegion();
    if (!AcquireGuardedNonRecursive((uint64_t)Mutex, UcPtr(Mutex), false)) {
        h_KeLeaveGuardedRegion();
    }
}

BOOLEAN h_KeTryToAcquireGuardedMutex(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return FALSE;
    h_KeEnterGuardedRegion();
    if (!AcquireGuardedNonRecursive((uint64_t)Mutex, UcPtr(Mutex), true)) {
        h_KeLeaveGuardedRegion();
        return FALSE;
    }
    return TRUE;
}

void h_KeReleaseGuardedMutex(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return;
    ReleaseGuardedNonRecursive((uint64_t)Mutex, UcPtr(Mutex));
    h_KeLeaveGuardedRegion();
}

void h_KeAcquireGuardedMutexUnsafe(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return;
    (void)AcquireGuardedNonRecursive((uint64_t)Mutex, UcPtr(Mutex), false);
}

void h_KeReleaseGuardedMutexUnsafe(_KGUARDED_MUTEX* Mutex) {
    if (!Mutex) return;
    ReleaseGuardedNonRecursive((uint64_t)Mutex, UcPtr(Mutex));
}

void h_KeEnterCriticalRegion() {
    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
        Eth->Tcb.KernelApcDisable--;
    }
}
void h_KeLeaveCriticalRegion() {
    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
        if (Eth->Tcb.KernelApcDisable < 0 && ++Eth->Tcb.KernelApcDisable == 0) {
            KeDeliverPendingApcsForCurrentThread();
        }
    }
}
void h_KeEnterGuardedRegion() {
    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
        Eth->Tcb.SpecialApcDisable--;
    }
}
void h_KeLeaveGuardedRegion() {
    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
        if (Eth->Tcb.SpecialApcDisable < 0 && ++Eth->Tcb.SpecialApcDisable == 0) {
            KeDeliverPendingApcsForCurrentThread();
        }
    }
}

void h_KeInitializeSemaphore(PVOID Semaphore, LONG Count, LONG Limit) {
    Logger::Log("{MAG}\tKeInitializeSemaphore: sem=%p count=%d limit=%d{RESET}\n", Semaphore, Count, Limit);
    if (!Semaphore) return;

    if (auto* HostObj = UcPtr((_KSEMAPHORE*)Semaphore)) {
        memset(HostObj, 0, sizeof(_KSEMAPHORE));
        HostObj->Header.Type = 5;
        HostObj->Header.Size = (UCHAR)(sizeof(_KSEMAPHORE) / 4);
        HostObj->Header.SignalState = Count;
        HostObj->Limit = Limit;
        uint64_t WlhUcAddr = (uint64_t)Semaphore + offsetof(_KSEMAPHORE, Header.WaitListHead);
        HostObj->Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
        HostObj->Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
    }

    LONG SafeLimit = (Limit > 0) ? Limit : 0x7FFFFFFFL;
    LONG SafeCount = (Count >= 0 && Count <= SafeLimit) ? Count : 0L;
    HANDLE HostSem = CreateSemaphoreW(NULL, SafeCount, SafeLimit, NULL);
    if (HostSem) HandleManager::RegisterOwnedHostHandle(HostSem);
    ReplaceSyncObjectWin32Handle((uintptr_t)Semaphore, HostSem);
}

LONG h_KeReleaseSemaphore(PVOID Semaphore, LONG Increment, LONG Adjustment, BOOLEAN Wait) {
    (void)Increment; (void)Wait;
    Logger::Log("{MAG}\tKeReleaseSemaphore: sem=%p adj=%d{RESET}\n", Semaphore, Adjustment);
    if (!Semaphore || Adjustment <= 0) return 0;

    HANDLE HostSem = nullptr;
    {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        auto It = MutexManager::mutex_manager.find((uintptr_t)Semaphore);
        if (It != MutexManager::mutex_manager.end()) {
            HostSem = (HANDLE)It->second;
        }
    }

    auto* HostObj = UcPtr((_KSEMAPHORE*)Semaphore);
    LONG PreviousCount = 0;
    if (HostObj) {
        for (;;) {
            LONG Cur = *((const volatile LONG*)&HostObj->Header.SignalState);
            if (HostObj->Limit > 0 && (Cur < 0 || Cur > HostObj->Limit - Adjustment)) {
                RaiseGuestExceptionFromHook(0xC0000047u /*STATUS_SEMAPHORE_LIMIT_EXCEEDED*/, 0);
                return Cur;
            }
            if (_InterlockedCompareExchange((volatile LONG*)&HostObj->Header.SignalState, Cur + Adjustment, Cur) == Cur) {
                PreviousCount = Cur;
                break;
            }
        }
    }
    if (HostSem) {
        LONG WinPrev = PreviousCount;
        if (!ReleaseSemaphore(HostSem, Adjustment, &WinPrev)) {
            if (HostObj) {
                _InterlockedExchangeAdd((volatile LONG*)&HostObj->Header.SignalState, -Adjustment);
            }
            if (GetLastError() == ERROR_TOO_MANY_POSTS) {
                RaiseGuestExceptionFromHook(0xC0000047u /*STATUS_SEMAPHORE_LIMIT_EXCEEDED*/, 0);
            }
            return PreviousCount;
        }
        if (!HostObj) {
            PreviousCount = WinPrev;
        }
    }
    return PreviousCount;
}

LONG h_KeReadStateSemaphore(PVOID Semaphore) {
    if (!Semaphore) return 0;
    const auto* HostSem = UcPtr((const _KSEMAPHORE*)Semaphore);
    return HostSem ? HostSem->Header.SignalState : 0;
}

bool KeOnDispatcherObjectAcquired(uint64_t ObjectUc, bool WasAbandoned) {
    if (!ObjectUc) return WasAbandoned;
    auto* HostHdr = (_DISPATCHER_HEADER*)UnicornMem::ResolveGuestToHost(ObjectUc);
    if (!HostHdr) return WasAbandoned;
    if (HostHdr->Type == 1 || HostHdr->Type == 9) {
        HostHdr->SignalState = 0; // SynchronizationEvent / TimerSynchronizationObject
        return false;
    }
    if (HostHdr->Type == 5) {
        _InterlockedDecrement((volatile LONG*)&HostHdr->SignalState); // SemaphoreObject
        return false;
    }
    if (HostHdr->Type == 2) {
        std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
        auto* Mut = (KevlarGuestKMutant*)HostHdr;
        const bool EffectiveAbandoned = WasAbandoned || ((Mut->Abandoned & 1u) != 0 && Mut->Header.SignalState > 0);
        if (EffectiveAbandoned) {
            Mut->Header.SignalState = 0;
            Mut->OwnerThread = UnicornThread::GetCurrentEthreadUc();
            Mut->Abandoned = 0;
        } else {
            Mut->Header.SignalState -= 1;
            Mut->OwnerThread = UnicornThread::GetCurrentEthreadUc();
        }
        if (Mut->Header.SignalState == 0 && Mut->ApcDisable) {
            if (auto* Eth = UnicornThread::GetCurrentEthread()) {
                Eth->Tcb.KernelApcDisable--;
            }
        }
        return EffectiveAbandoned;
    }
    return WasAbandoned;
}

void KeAbandonThreadMutants(uint64_t ExitingEthreadUc) {
    if (!ExitingEthreadUc) return;
    std::lock_guard<std::mutex> Guard(MutexManager::MutexLock);
    for (uint64_t MutVa : gKnownMutantVas) {
        auto* Mut = (KevlarGuestKMutant*)UnicornMem::ResolveGuestToHost(MutVa);
        if (Mut && Mut->Header.Type == 2 && Mut->OwnerThread == ExitingEthreadUc && Mut->Header.SignalState <= 0) {
            Mut->Header.SignalState = 1;
            Mut->OwnerThread = 0;
            Mut->Abandoned = 1;
        }
    }
}

ULONG h_KeCapturePersistentThreadState(
    PVOID Context,
    PVOID Thread,
    ULONG BugCheckCode,
    ULONG_PTR BugCheckParameter1,
    ULONG_PTR BugCheckParameter2,
    ULONG_PTR BugCheckParameter3,
    ULONG_PTR BugCheckParameter4,
    PVOID DumpHeader) {
    Logger::Log("{GRY}\tKeCapturePersistentThreadState: ctx=%p thread=%p bugcheck=0x%x dumpHdr=%p{RESET}\n",
        Context, Thread, BugCheckCode, DumpHeader);

    const uint64_t DumpHeaderUc = (uint64_t)(uintptr_t)DumpHeader;
    if (!DumpHeaderUc) {
        return 0;
    }

    uint8_t* DumpHost = (uint8_t*)UnicornMem::UcToHost(DumpHeaderUc);
    if (!DumpHost) {
        return 0;
    }

    constexpr uint64_t kMaxDumpSize = 0x40000ULL;
    uint64_t Span = 0;
    while (Span < kMaxDumpSize) {
        const uint64_t CurVa = DumpHeaderUc + Span;
        const uint64_t PageRem = 0x1000ULL - (CurVa & 0xFFFULL);
        const uint64_t Step = (kMaxDumpSize - Span < PageRem) ? (kMaxDumpSize - Span) : PageRem;
        uint8_t* CurHost = (uint8_t*)UnicornMem::UcToHost(CurVa);
        if (!CurHost || CurHost != DumpHost + Span) {
            break;
        }
        if (Step > 1 && (uint8_t*)UnicornMem::UcToHost(CurVa + Step - 1ULL) != DumpHost + Span + Step - 1ULL) {
            break;
        }
        Span += Step;
    }
    if (Span < 0x1000ULL) {
        return 0;
    }

    auto WriteU32 = [&](uint64_t Off, uint32_t Val) {
        if (Off + sizeof(Val) <= Span) memcpy(DumpHost + Off, &Val, sizeof(Val));
    };
    auto WriteU64 = [&](uint64_t Off, uint64_t Val) {
        if (Off + sizeof(Val) <= Span) memcpy(DumpHost + Off, &Val, sizeof(Val));
    };
    auto MeasureContigHost = [](uint64_t Va, uint64_t MaxLen) -> const uint8_t* {
        if (!Va) return nullptr;
        const uint8_t* Base = (const uint8_t*)UnicornMem::ResolveGuestToHost(Va);
        if (!Base) return nullptr;
        return Base;
    };
    auto CopyGuestSpan = [&](uint64_t SrcVa, uint64_t DstOff, uint64_t Len, uc_engine* Uc) -> bool {
        if (!SrcVa || DstOff + Len > Span) return false;
        const uint8_t* Base = (const uint8_t*)UnicornMem::ResolveGuestToHost(SrcVa);
        if (Base && (const uint8_t*)UnicornMem::ResolveGuestToHost(SrcVa + Len - 1ULL) == Base + Len - 1ULL) {
            memcpy(DumpHost + DstOff, Base, (size_t)Len);
            return true;
        }
        if (Uc && uc_mem_read(Uc, SrcVa, DumpHost + DstOff, (size_t)Len) == UC_ERR_OK) {
            return true;
        }
        return false;
    };

    const uint64_t FillEnd = (Span < 0x2000ULL) ? Span : 0x2000ULL;
    const uint32_t PageSig = 0x45474150u; // 'PAGE'
    for (uint64_t Off = 0; Off + 4 <= FillEnd; Off += 4) {
        memcpy(DumpHost + Off, &PageSig, sizeof(PageSig));
    }
    if (Span > FillEnd) {
        memset(DumpHost + FillEnd, 0, (size_t)(Span - FillEnd));
    }

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    const uint64_t ThreadUc = Thread ? (uint64_t)(uintptr_t)Thread : UnicornThread::GetCurrentEthreadUc();
    const uint8_t* ThreadHost = MeasureContigHost(ThreadUc, 0x798ULL);
    uint64_t ProcUc = 0;
    if (ThreadHost && (const uint8_t*)UnicornMem::ResolveGuestToHost(ThreadUc + 0xBFULL) == ThreadHost + 0xBFULL) {
        memcpy(&ProcUc, ThreadHost + 0xB8, sizeof(ProcUc));
    }
    if (!ProcUc) ProcUc = EPROCESS_BASE_UC;

    const uint8_t* ProcHost = MeasureContigHost(ProcUc, 0x840ULL);
    uint64_t DirTableBase = 0;
    if (ProcHost && (const uint8_t*)UnicornMem::ResolveGuestToHost(ProcUc + 0x2FULL) == ProcHost + 0x2FULL) {
        memcpy(&DirTableBase, ProcHost + 0x28, sizeof(DirTableBase));
        DirTableBase &= ~0xFFFULL;
    }
    if (!DirTableBase && Uc) {
        uint64_t Cr3 = 0;
        if (uc_reg_read(Uc, UC_X86_REG_CR3, &Cr3) == UC_ERR_OK) {
            DirTableBase = Cr3 & ~0xFFFULL;
        }
    }
    if (!DirTableBase) DirTableBase = 0x1AD000ULL;

    uint64_t NtosBaseUc = 0;
    uint64_t NtosSize = 0;
    const uint8_t* NtosHost = nullptr;
    uint64_t KdbgRva = 0;
    uint32_t KdbgSize = 0x3A0u;
    uint64_t PsActiveProcessHeadUc = 0;
    uint64_t PfnDatabaseVal = 0;

    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (_stricmp(Mod.Name.c_str(), "ntoskrnl.exe") != 0) continue;
        NtosBaseUc = Mod.UcBase;
        NtosSize = Mod.Size;
        NtosHost = (const uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
        if (Mod.Pe && NtosHost) {
            const uint64_t CaptureRva = Mod.Pe->GetExport(std::string("KeCapturePersistentThreadState"));
            if (CaptureRva && CaptureRva < Mod.Size) {
                const uint64_t ScanEnd = (CaptureRva + 0x400ULL < Mod.Size) ? (CaptureRva + 0x400ULL) : Mod.Size;
                for (uint64_t Off = CaptureRva; Off + 14 <= ScanEnd; ++Off) {
                    const uint8_t* P = NtosHost + Off;
                    // lea rax, [rip+disp32]; mov [rbx+0x80], rax
                    if (!KdbgRva && P[0] == 0x48 && P[1] == 0x8D && P[2] == 0x05 &&
                        P[7] == 0x48 && P[8] == 0x89 && P[9] == 0x83 &&
                        P[10] == 0x80 && P[11] == 0x00 && P[12] == 0x00 && P[13] == 0x00) {
                        const int32_t Disp = ReadLe<int32_t>(P + 3);
                        const int64_t Target = (int64_t)(Off + 7) + (int64_t)Disp;
                        if (Target > 0 && (uint64_t)Target < Mod.Size) {
                            KdbgRva = (uint64_t)Target;
                            for (uint64_t K = 14; K + 10 <= 38 && Off + K + 10 <= ScanEnd; ++K) {
                                const uint8_t* S = NtosHost + Off + K;
                                // mov dword ptr [rbx+0x2074], imm32
                                if (S[0] == 0xC7 && S[1] == 0x83 &&
                                    S[2] == 0x74 && S[3] == 0x20 && S[4] == 0x00 && S[5] == 0x00) {
                                    uint32_t ParsedSize = 0;
                                    memcpy(&ParsedSize, S + 6, sizeof(ParsedSize));
                                    if (ParsedSize >= 0x200u && ParsedSize <= 0x1000u) {
                                        KdbgSize = ParsedSize;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    // lea rax, [rip+disp32]; mov [rbx+0x28], rax (PsActiveProcessHead)
                    if (!PsActiveProcessHeadUc && Off + 11 <= ScanEnd &&
                        P[0] == 0x48 && P[1] == 0x8D && P[2] == 0x05 &&
                        P[7] == 0x48 && P[8] == 0x89 && P[9] == 0x43 && P[10] == 0x28) {
                        const int32_t Disp = ReadLe<int32_t>(P + 3);
                        const int64_t Target = (int64_t)(Off + 7) + (int64_t)Disp;
                        if (Target > 0 && (uint64_t)Target < Mod.Size) {
                            PsActiveProcessHeadUc = NtosBaseUc + (uint64_t)Target;
                        }
                    }
                    // mov rax, [rip+disp32]; mov [rbx+0x18], rax (MmPfnDatabase)
                    if (!PfnDatabaseVal && Off + 11 <= ScanEnd &&
                        P[0] == 0x48 && P[1] == 0x8B && P[2] == 0x05 &&
                        P[7] == 0x48 && P[8] == 0x89 && P[9] == 0x43 && P[10] == 0x18) {
                        const int32_t Disp = ReadLe<int32_t>(P + 3);
                        const int64_t Target = (int64_t)(Off + 7) + (int64_t)Disp;
                        if (Target > 0 && (uint64_t)Target + 8 <= Mod.Size) {
                            memcpy(&PfnDatabaseVal, NtosHost + (uint64_t)Target, sizeof(PfnDatabaseVal));
                        }
                    }
                }
            }
        }
        break;
    }

    const uint64_t LoadedModListUc = (uint64_t)Environment::PsLoadedModuleList;
    const uint64_t EffectivePfnBase = PfnDatabaseVal ? PfnDatabaseVal : 0xFFFFFA8000000000ULL;
    const uint64_t ContextUc = (uint64_t)(uintptr_t)Context;
    uint64_t ContextRip = 0;

    WriteU32(0x000, 0x45474150u); // 'PAGE'
    WriteU32(0x004, 0x34365544u); // 'DU64' -> "PAGEDU64"
    WriteU32(0x008, 0xFu);
    WriteU32(0x00C, KevlarTelemetry::GetEffectiveOsVersion().Build & 0xFFFFu);
    WriteU64(0x010, DirTableBase);
    WriteU64(0x018, EffectivePfnBase);
    WriteU64(0x020, LoadedModListUc);
    WriteU64(0x028, PsActiveProcessHeadUc);
    WriteU32(0x030, 0x8664u);
    WriteU32(0x034, (uint32_t)KevlarGlobal::GetVirtualProcessorCount());
    WriteU32(0x038, BugCheckCode);
    WriteU64(0x040, (uint64_t)BugCheckParameter1);
    WriteU64(0x048, (uint64_t)BugCheckParameter2);
    WriteU64(0x050, (uint64_t)BugCheckParameter3);
    WriteU64(0x058, (uint64_t)BugCheckParameter4);
    WriteU64(0x080, KdbgRva ? (NtosBaseUc + KdbgRva) : (DumpHeaderUc + 0x2080ULL));

    if (CopyGuestSpan(ContextUc, 0x348ULL, 0x4D0ULL, Uc)) {
        memcpy(&ContextRip, DumpHost + 0x348ULL + 0xF8ULL, sizeof(ContextRip));
    }

    WriteU32(0xF00, 0x80000003u);
    WriteU32(0xF04, 1u);
    WriteU64(0xF08, 0ULL);
    WriteU64(0xF10, ContextRip);
    WriteU32(0xF18, 0u);
    WriteU32(0xF98, 4u); // DUMP_TYPE_TRIAGE
    WriteU64(0xFA0, kMaxDumpSize);

    uint64_t SystemTime = 0;
    uint64_t InterruptTime = 0;
    if (const uint8_t* Kusd = (const uint8_t*)UnicornMem::UcToHost(KUSD_BASE_UC)) {
        memcpy(&InterruptTime, Kusd + 0x08, sizeof(InterruptTime));
        memcpy(&SystemTime, Kusd + 0x14, sizeof(SystemTime));
    }
    WriteU64(0xFA8, SystemTime);
    WriteU64(0x1030, InterruptTime);
    WriteU32(0x1038, 0x49Fu);
    WriteU32(0x1050, 0x18u);

    WriteU32(0x2000, 1u);
    WriteU32(0x2004, (uint32_t)kMaxDumpSize);
    WriteU32(0x2008, 0x3FFFCu);
    WriteU32(0x200C, 0x348u);
    WriteU32(0x2010, 0xF00u);
    WriteU32(0x201C, 0x2420u);
    WriteU32(0x2020, 0xF320u);
    WriteU32(0x2024, 0xFB60u);
    WriteU32(0x2070, 0x2080u);
    WriteU32(0x2074, KdbgSize);

    if (0x2080ULL + KdbgSize <= Span) {
        if (KdbgRva && NtosHost && KdbgRva + KdbgSize <= NtosSize) {
            memcpy(DumpHost + 0x2080ULL, NtosHost + KdbgRva, KdbgSize);
        } else {
            memset(DumpHost + 0x2080ULL, 0, KdbgSize);
        }
        WriteU32(0x2080ULL + 0x10ULL, 0x4742444Bu); // 'KDBG'
        WriteU32(0x2080ULL + 0x14ULL, KdbgSize);
        WriteU64(0x2080ULL + 0x18ULL, NtosBaseUc);
        WriteU64(0x2080ULL + 0x48ULL, LoadedModListUc);
        if (PsActiveProcessHeadUc) {
            WriteU64(0x2080ULL + 0x50ULL, PsActiveProcessHeadUc);
        }
        if (KdbgSize >= 0x368u) {
            WriteU64(0x2080ULL + 0x360ULL, GuestPageTables::kPteBaseVa);
        }
    }

    if (Span >= 0x10300ULL) {
        uint64_t KprcbUc = 0;
        if (Uc) {
            uint64_t GsBase = 0;
            if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase >= 0xFFFF800000000000ULL) {
                if (const uint8_t* KpcrHost = (const uint8_t*)UnicornMem::UcToHost(GsBase)) {
                    memcpy(&KprcbUc, KpcrHost + 0x20, sizeof(KprcbUc));
                }
            }
        }
        if (!KprcbUc) KprcbUc = KPCR_BASE_UC + 0x180ULL;
        CopyGuestSpan(KprcbUc, 0x2420ULL, 0xCF00ULL, Uc);
        CopyGuestSpan(ProcUc, 0xF320ULL, 0x840ULL, Uc);
        CopyGuestSpan(ThreadUc, 0xFB60ULL, 0x798ULL, Uc);
    }

    if (Span >= kMaxDumpSize) {
        WriteU32(0x3FFFCULL, 0x44475254u); // 'TRGD'
    }

    Logger::Log("{GRN}\tKeCapturePersistentThreadState: wrote PAGEDU64 span=0x%llx cr3=0x%llx kdbgRva=0x%llx{RESET}\n",
        (unsigned long long)Span, (unsigned long long)DirTableBase, (unsigned long long)KdbgRva);
    return (ULONG)(Span >= kMaxDumpSize ? kMaxDumpSize : Span);
}

void h_KeLeaveCriticalRegionThread(_KTHREAD* A1) {
    auto A1Host = UcPtr(A1);
    if (!A1Host) return;
    SHORT* ApcDisable = (SHORT*)((uint8_t*)A1Host + 0x1E4);
    if (*ApcDisable < 0 && ++(*ApcDisable) == 0) {
        if ((uint64_t)A1 == UnicornThread::GetCurrentEthreadUc()) {
            KeDeliverPendingApcsForCurrentThread();
        } else {
            KeNotifyThreadApcUnmasked((uint64_t)A1);
        }
    }
}

void h_KeGenericCallDpc(PVOID Routine, PVOID Context) {
    if (!Routine) return;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return;
    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(Uc, 0x80, 'cpDG');
    auto* ScratchHost = ScratchUc ? (uint8_t*)UnicornMem::UcToHost(ScratchUc) : nullptr;
    if (!ScratchUc || !ScratchHost) return;
    memset(ScratchHost, 0, 0x80);
    WriteLe<LONG>(ScratchHost + 0x40, static_cast<LONG>(1)); // Done counter
    WriteLe<LONG>(ScratchHost + 0x44, static_cast<LONG>(1)); // Barrier counter
    UnicornEmu::InvokeGuestFunction(
        (uint64_t)(uintptr_t)Routine,
        ScratchUc,
        (uint64_t)(uintptr_t)Context,
        ScratchUc + 0x40,
        ScratchUc + 0x44,
        4);
    UnicornMem::FreePool(Uc, ScratchUc);
}

void h_KeSignalCallDpcDone(PVOID SystemArgument1) {
    if (!SystemArgument1) return;
    if (auto* HostDone = (volatile LONG*)UcPtr((LONG*)SystemArgument1)) {
        InterlockedDecrement(HostDone);
    }
}

BOOLEAN h_KeSignalCallDpcSynchronize(PVOID SystemArgument2) {
    if (SystemArgument2) {
        if (auto* HostBarrier = (volatile LONG*)UcPtr((LONG*)SystemArgument2)) {
            InterlockedDecrement(HostBarrier);
        }
    }
    return TRUE;
}
