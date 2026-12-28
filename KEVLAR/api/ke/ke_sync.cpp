#include "include/common.h"
#include "ke_sync.h"
#include "ke_misc.h"
#include "api/rtl/crt_string.h"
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

void h_KeCapturePersistentThreadState(PVOID Thread, ULONG BugCheckCode, ULONG BugCheckParameter1, ULONG BugCheckParameter2, ULONG BugCheckParameter3, ULONG BugCheckParameter4, PVOID Context) {
    Logger::Log("{GRY}\tKeCapturePersistentThreadState: thread=%p bugcheck=0x%x{RESET}\n", Thread, BugCheckCode);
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
