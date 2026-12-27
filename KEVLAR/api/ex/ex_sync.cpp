#include "include/common.h"
#include "ex_sync.h"
#include "api/ke/ke_apc.h"
#include <condition_variable>
#include <unordered_map>
#include <vector>
#include <mutex>

#define EX_SPIN_LOCK volatile LONG

namespace {
std::mutex g_SListLock;

struct HostEresourceState {
    uint64_t ExclusiveOwner = 0;
    uint32_t ExclusiveCount = 0;
    uint32_t ExclusiveWaiters = 0;
    uint32_t SharedWaiters = 0;
    std::unordered_map<uint64_t, uint32_t> SharedOwners;
};
std::mutex g_EresMutex;
std::condition_variable g_EresCv;
std::unordered_map<uint64_t, HostEresourceState> g_EresTable;

struct NonRecursiveFastMutexState {
    bool Locked = false;
    uint64_t OwnerThreadUc = 0;
};
std::mutex g_FastMutexLock;
std::condition_variable g_FastMutexCv;
std::unordered_map<uint64_t, NonRecursiveFastMutexState> g_FastMutexTable;

std::mutex g_PushLockWaitMutex;
std::condition_variable g_PushLockWaitCv;

bool AcquireFastMutexNonRecursive(PFAST_MUTEX FastMutex, bool TryOnly, bool RaiseToApc) {
    if (!FastMutex) return false;
    auto* Fm = UcPtr(FastMutex);
    const uint64_t Key = (uint64_t)FastMutex;
    const uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    auto* CurCtx = UnicornThread::GetCurrent();
    auto ShouldAbort = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
    };

    std::unique_lock<std::mutex> Lk(g_FastMutexLock);
    auto& St = g_FastMutexTable[Key];
    if (St.Locked) {
        if (TryOnly) {
            return false;
        }
        if (Fm) {
            Fm->Contention++;
        }
        while (St.Locked && !ShouldAbort()) {
            g_FastMutexCv.wait_for(Lk, std::chrono::milliseconds(25));
        }
        if (St.Locked) {
            return false;
        }
    }

    St.Locked = true;
    St.OwnerThreadUc = CurTid;

    uint8_t OldIrql = 0;
    if (RaiseToApc) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        OldIrql = UnicornEmu::GetEngineIrql(Uc);
        if (OldIrql < 1) {
            UnicornEmu::SetEngineIrql(Uc, 1 /* APC_LEVEL */);
        }
    }

    if (Fm) {
        if (RaiseToApc) {
            Fm->OldIrql = OldIrql;
        }
        Fm->Owner = (_KTHREAD*)CurTid;
        Fm->Count = 0;
    }
    return true;
}

void ReleaseFastMutexNonRecursive(PFAST_MUTEX FastMutex, bool RestoreIrqlFromStruct) {
    if (!FastMutex) return;
    auto* Fm = UcPtr(FastMutex);
    uint8_t RestoreIrql = 0;
    {
        std::lock_guard<std::mutex> Lk(g_FastMutexLock);
        auto It = g_FastMutexTable.find((uint64_t)FastMutex);
        if (It != g_FastMutexTable.end()) {
            It->second.Locked = false;
            It->second.OwnerThreadUc = 0;
        }
        if (Fm) {
            if (RestoreIrqlFromStruct) {
                RestoreIrql = (uint8_t)(Fm->OldIrql & 0xFu);
                Fm->OldIrql = 0;
            }
            Fm->Owner = nullptr;
            Fm->Count = 1;
        }
    }
    g_FastMutexCv.notify_one();

    if (RestoreIrqlFromStruct) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornEmu::SetEngineIrql(Uc, RestoreIrql);
        if (RestoreIrql == 0u) {
            KeDeliverPendingApcsForCurrentThread();
        }
    }
}

void SyncGuestEresourceLocked(_ERESOURCE* HostRes, const HostEresourceState& St) {
    if (!HostRes) return;
    HostRes->NumberOfExclusiveWaiters = St.ExclusiveWaiters;
    HostRes->NumberOfSharedWaiters = St.SharedWaiters;
    if (St.ExclusiveCount > 0) {
        HostRes->Flag |= 0x80;
        HostRes->ActiveCount = 1;
        HostRes->ActiveEntries = 1;
        HostRes->OwnerEntry.OwnerThread = St.ExclusiveOwner;
        HostRes->OwnerEntry.OwnerCount = (LONG)St.ExclusiveCount;
    } else if (!St.SharedOwners.empty()) {
        HostRes->Flag &= ~0x80;
        uint32_t TotalShared = 0;
        uint64_t FirstTid = 0;
        uint32_t FirstCnt = 0;
        for (const auto& [Tid, Cnt] : St.SharedOwners) {
            if (!FirstTid) { FirstTid = Tid; FirstCnt = Cnt; }
            TotalShared += Cnt;
        }
        HostRes->ActiveCount = (SHORT)St.SharedOwners.size();
        HostRes->ActiveEntries = (ULONG)St.SharedOwners.size();
        HostRes->OwnerEntry.OwnerThread = FirstTid;
        HostRes->OwnerEntry.OwnerCount = (LONG)FirstCnt;
        (void)TotalShared;
    } else {
        HostRes->Flag &= ~0x80;
        HostRes->ActiveCount = 0;
        HostRes->ActiveEntries = 0;
        HostRes->OwnerEntry.OwnerThread = 0;
        HostRes->OwnerEntry.OwnerCount = 0;
    }
}
}

_ETHREAD* h_KeGetCurrentThread();

void h_ExAcquireFastMutex(PFAST_MUTEX FastMutex) {
    (void)AcquireFastMutexNonRecursive(FastMutex, false, true);
}

BOOLEAN h_ExTryToAcquireFastMutex(PFAST_MUTEX FastMutex) {
    return AcquireFastMutexNonRecursive(FastMutex, true, true) ? TRUE : FALSE;
}

void h_ExReleaseFastMutex(PFAST_MUTEX FastMutex) {
    ReleaseFastMutexNonRecursive(FastMutex, true);
}

void h_RtlInitializeSListHead(PSLIST_HEADER SListHead) {
    if (!SListHead) return;
    std::lock_guard<std::mutex> G(g_SListLock);
    if (auto* HostHead = UnicornMem::UcToHost((uint64_t)SListHead)) {
        memset(HostHead, 0, sizeof(SLIST_HEADER));
    }
}

_SLIST_ENTRY* h_ExpInterlockedPushEntrySList(PSLIST_HEADER SListHead, _SLIST_ENTRY* ListEntry) {
    if (!SListHead || !ListEntry) return nullptr;
    std::lock_guard<std::mutex> G(g_SListLock);
    auto* HostHead = (SLIST_HEADER*)UnicornMem::UcToHost((uint64_t)SListHead);
    auto* HostEntry = (uint64_t*)UnicornMem::UcToHost((uint64_t)ListEntry);
    if (!HostHead || !HostEntry) return nullptr;
    uint64_t PrevUc = ((uint64_t)HostHead->HeaderX64.NextEntry) << 4;
    *HostEntry = PrevUc;
    HostHead->HeaderX64.Depth++;
    HostHead->HeaderX64.Sequence++;
    HostHead->HeaderX64.NextEntry = ((uint64_t)ListEntry) >> 4;
    return (_SLIST_ENTRY*)PrevUc;
}

_SLIST_ENTRY* h_ExpInterlockedPopEntrySList(PSLIST_HEADER SListHead) {
    if (!SListHead) return nullptr;
    std::lock_guard<std::mutex> G(g_SListLock);
    auto* HostHead = (SLIST_HEADER*)UnicornMem::UcToHost((uint64_t)SListHead);
    if (!HostHead) return nullptr;
    uint64_t PoppedUc = ((uint64_t)HostHead->HeaderX64.NextEntry) << 4;
    if (!PoppedUc) return nullptr;
    uint64_t NextUc = 0;
    if (auto* HostEntry = (const uint64_t*)UnicornMem::UcToHost(PoppedUc)) {
        NextUc = *HostEntry;
    }
    if (HostHead->HeaderX64.Depth > 0) HostHead->HeaderX64.Depth--;
    HostHead->HeaderX64.Sequence++;
    HostHead->HeaderX64.NextEntry = NextUc >> 4;
    return (_SLIST_ENTRY*)PoppedUc;
}

_SLIST_ENTRY* h_ExpInterlockedFlushSList(PSLIST_HEADER SListHead) {
    if (!SListHead) return nullptr;
    std::lock_guard<std::mutex> G(g_SListLock);
    auto* HostHead = (SLIST_HEADER*)UnicornMem::UcToHost((uint64_t)SListHead);
    if (!HostHead) return nullptr;
    uint64_t FirstUc = ((uint64_t)HostHead->HeaderX64.NextEntry) << 4;
    HostHead->HeaderX64.Depth = 0;
    HostHead->HeaderX64.Sequence++;
    HostHead->HeaderX64.NextEntry = 0;
    return (_SLIST_ENTRY*)FirstUc;
}

USHORT h_ExQueryDepthSList(PSLIST_HEADER SListHead) {
    if (!SListHead) return 0;
    std::lock_guard<std::mutex> G(g_SListLock);
    auto* HostHead = (const SLIST_HEADER*)UnicornMem::UcToHost((uint64_t)SListHead);
    return HostHead ? (USHORT)HostHead->HeaderX64.Depth : 0;
}

void h_ExAcquireFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    (void)AcquireFastMutexNonRecursive(FastMutex, false, false);
}

void h_ExReleaseFastMutexUnsafe(PFAST_MUTEX FastMutex) {
    ReleaseFastMutexNonRecursive(FastMutex, false);
}

void h_ExInitializePushLock(volatile uint64_t* PushLock) {
    auto HostLock = PushLock ? UcPtr((uint64_t*)PushLock) : nullptr;
    if (HostLock) *HostLock = 0;
}

void h_ExAcquirePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_ExfAcquirePushLockExclusive(PushLock);
}

void h_ExReleasePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_ExfReleasePushLockExclusive(PushLock);
}

void h_ExAcquirePushLockSharedEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_ExfAcquirePushLockShared(PushLock);
}

void h_ExReleasePushLockSharedEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_ExfReleasePushLockShared(PushLock);
}

void h_ExfAcquirePushLockExclusive(volatile uint64_t* PushLock) {
    if (!PushLock) return;
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    if (!HostLock) return;
    for (int Spin = 0; Spin < 64 && !KevlarGlobal::StopRequested; Spin++) {
        LONG64 Cur = *HostLock;
        if ((Cur & 1LL) == 0) {
            if (_InterlockedCompareExchange64(HostLock, 1LL, Cur) == Cur)
                return;
        }
        _mm_pause();
    }
    auto* CurCtx = UnicornThread::GetCurrent();
    auto ShouldAbort = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
    };
    std::unique_lock<std::mutex> Lk(g_PushLockWaitMutex);
    while (!ShouldAbort()) {
        LONG64 Cur = *HostLock;
        if ((Cur & 1LL) == 0) {
            if (_InterlockedCompareExchange64(HostLock, 1LL, Cur) == Cur)
                return;
            continue;
        }
        g_PushLockWaitCv.wait_for(Lk, std::chrono::milliseconds(5));
    }
}

void h_ExfAcquirePushLockShared(volatile uint64_t* PushLock) {
    if (!PushLock) return;
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    if (!HostLock) return;
    for (int Spin = 0; Spin < 64 && !KevlarGlobal::StopRequested; Spin++) {
        LONG64 Cur = *HostLock;
        if ((Cur & 3LL) == 0 || ((Cur & 2LL) == 0 && (Cur & ~0xFULL) != 0)) {
            LONG64 Next = ((Cur & ~0xFULL) + 0x10LL) | 1LL;
            if (_InterlockedCompareExchange64(HostLock, Next, Cur) == Cur)
                return;
        }
        _mm_pause();
    }
    auto* CurCtx = UnicornThread::GetCurrent();
    auto ShouldAbort = [&]() -> bool {
        return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
    };
    std::unique_lock<std::mutex> Lk(g_PushLockWaitMutex);
    while (!ShouldAbort()) {
        LONG64 Cur = *HostLock;
        if ((Cur & 3LL) == 0 || ((Cur & 2LL) == 0 && (Cur & ~0xFULL) != 0)) {
            LONG64 Next = ((Cur & ~0xFULL) + 0x10LL) | 1LL;
            if (_InterlockedCompareExchange64(HostLock, Next, Cur) == Cur)
                return;
            continue;
        }
        g_PushLockWaitCv.wait_for(Lk, std::chrono::milliseconds(5));
    }
}

void h_ExfReleasePushLockExclusive(volatile uint64_t* PushLock) {
    if (!PushLock) return;
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    if (!HostLock) return;
    {
        std::lock_guard<std::mutex> Lk(g_PushLockWaitMutex);
        _InterlockedExchange64(HostLock, 0LL);
    }
    g_PushLockWaitCv.notify_all();
}

void h_ExfReleasePushLockShared(volatile uint64_t* PushLock) {
    if (!PushLock) return;
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    if (!HostLock) return;
    {
        std::lock_guard<std::mutex> Lk(g_PushLockWaitMutex);
        while (!KevlarGlobal::StopRequested) {
            LONG64 Cur = *HostLock;
            LONG64 ShareCount = (Cur >> 4);
            LONG64 Next = (ShareCount > 1) ? (((ShareCount - 1) << 4) | 1LL) : 0LL;
            if (_InterlockedCompareExchange64(HostLock, Next, Cur) == Cur)
                break;
        }
    }
    g_PushLockWaitCv.notify_all();
}

void h_ExfReleasePushLock(volatile uint64_t* PushLock) {
    if (!PushLock) return;
    auto HostLock = (volatile LONG64*)UcPtr((uint64_t*)PushLock);
    if (!HostLock) return;
    LONG64 Cur = *HostLock;
    if ((Cur >> 4) >= 1) {
        h_ExfReleasePushLockShared(PushLock);
    } else {
        h_ExfReleasePushLockExclusive(PushLock);
    }
}

__int64 __fastcall ExpWaitForSpinLockSharedAndAcquire(EX_SPIN_LOCK* a1);
__int64 __fastcall ExpWaitForSpinLockExclusiveAndAcquire(volatile LONG* a1);

void h_ExAcquireSpinLockExclusiveAtDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return;
    if (_interlockedbittestandset(HostLock, 0x1Fu)) {
        ExpWaitForSpinLockExclusiveAndAcquire(HostLock);
    }
    uint32_t v2 = *(volatile uint32_t*)HostLock;
    if ((v2 & 0xBFFFFFFFu) != 0x80000000u) {
        do {
            if (KevlarGlobal::StopRequested) break;
            if ((v2 & 0x40000000u) == 0) {
                uint32_t v4 = (uint32_t)_InterlockedCompareExchange(HostLock, (LONG)(v2 | 0x40000000u), (LONG)v2);
                bool ok = (v2 == v4);
                v2 = v4;
                if (!ok) continue;
            }
            _mm_pause();
            v2 = *(volatile uint32_t*)HostLock;
        } while (!KevlarGlobal::StopRequested && (v2 & 0xBFFFFFFFu) != 0x80000000u);
    }
}

void h_ExReleaseSpinLockExclusiveFromDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) _InterlockedExchange(HostLock, 0);
}

void h_ExAcquireSpinLockSharedAtDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return;
    _m_prefetchw((const void*)HostLock);
    LONG v2 = *HostLock & 0x7FFFFFFF;
    if (v2 != _InterlockedCompareExchange(HostLock, v2 + 1, v2)) {
        ExpWaitForSpinLockSharedAndAcquire(HostLock);
    }
}

void h_ExReleaseSpinLockSharedFromDpcLevel(volatile LONG* SpinLock) {
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) {
        _InterlockedAnd(HostLock, 0xBFFFFFFF);
        _InterlockedDecrement(HostLock);
    }
}

BOOLEAN h_ExAcquireResourceExclusiveLite(_ERESOURCE* Resource, BOOLEAN Wait) {
    if (!Resource) return FALSE;
    auto HostRes = UcPtr(Resource);
    if (!HostRes) return FALSE;
    uint64_t Key = (uint64_t)Resource;
    uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    std::unique_lock<std::mutex> Lk(g_EresMutex);
    auto& St = g_EresTable[Key];
    auto CanAcquire = [&]() -> bool {
        if (St.ExclusiveCount > 0) return St.ExclusiveOwner == CurTid;
        return St.SharedOwners.empty();
    };
    if (!CanAcquire()) {
        if (!Wait) return FALSE;
        auto* CurCtx = UnicornThread::GetCurrent();
        auto ShouldAbort = [&]() -> bool {
            return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
        };
        St.ExclusiveWaiters++;
        SyncGuestEresourceLocked(HostRes, St);
        while (!CanAcquire() && !ShouldAbort()) {
            g_EresCv.wait_for(Lk, std::chrono::milliseconds(25));
        }
        if (St.ExclusiveWaiters > 0) St.ExclusiveWaiters--;
        SyncGuestEresourceLocked(HostRes, St);
        if (!CanAcquire()) return FALSE;
    }
    St.ExclusiveOwner = CurTid;
    St.ExclusiveCount++;
    SyncGuestEresourceLocked(HostRes, St);
    return TRUE;
}

BOOLEAN h_ExTryToAcquireResourceExclusiveLite(_ERESOURCE* Resource) {
    return h_ExAcquireResourceExclusiveLite(Resource, FALSE);
}

BOOLEAN h_ExAcquireResourceSharedLite(_ERESOURCE* Resource, BOOLEAN Wait) {
    if (!Resource) return FALSE;
    auto HostRes = UcPtr(Resource);
    if (!HostRes) return FALSE;
    uint64_t Key = (uint64_t)Resource;
    uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    std::unique_lock<std::mutex> Lk(g_EresMutex);
    auto& St = g_EresTable[Key];
    if (St.ExclusiveCount > 0 && St.ExclusiveOwner == CurTid) {
        St.ExclusiveCount++;
        SyncGuestEresourceLocked(HostRes, St);
        return TRUE;
    }
    auto CanAcquireShared = [&]() -> bool {
        return St.ExclusiveCount == 0;
    };
    if (!CanAcquireShared()) {
        if (!Wait) return FALSE;
        auto* CurCtx = UnicornThread::GetCurrent();
        auto ShouldAbort = [&]() -> bool {
            return KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
        };
        St.SharedWaiters++;
        SyncGuestEresourceLocked(HostRes, St);
        while (!CanAcquireShared() && !ShouldAbort()) {
            g_EresCv.wait_for(Lk, std::chrono::milliseconds(25));
        }
        if (St.SharedWaiters > 0) St.SharedWaiters--;
        SyncGuestEresourceLocked(HostRes, St);
        if (!CanAcquireShared()) return FALSE;
    }
    St.SharedOwners[CurTid]++;
    SyncGuestEresourceLocked(HostRes, St);
    return TRUE;
}

void h_ExReleaseResourceForThreadLite(_ERESOURCE* Resource, ULONG_PTR ResourceThreadId) {
    if (!Resource) return;
    auto HostRes = UcPtr(Resource);
    if (!HostRes) return;
    uint64_t Key = (uint64_t)Resource;
    uint64_t TargetTid = ResourceThreadId ? (uint64_t)ResourceThreadId : UnicornThread::GetCurrentEthreadUc();
    {
        std::lock_guard<std::mutex> Lk(g_EresMutex);
        auto It = g_EresTable.find(Key);
        if (It != g_EresTable.end()) {
            auto& St = It->second;
            if (St.ExclusiveCount > 0 && (St.ExclusiveOwner == TargetTid || ResourceThreadId == 0)) {
                St.ExclusiveCount--;
                if (St.ExclusiveCount == 0) St.ExclusiveOwner = 0;
            } else {
                auto SIt = St.SharedOwners.find(TargetTid);
                if (SIt == St.SharedOwners.end() && !St.SharedOwners.empty()) SIt = St.SharedOwners.begin();
                if (SIt != St.SharedOwners.end()) {
                    if (--SIt->second == 0) St.SharedOwners.erase(SIt);
                }
            }
            SyncGuestEresourceLocked(HostRes, St);
        }
    }
    g_EresCv.notify_all();
}

void h_ExReleaseResourceLite(_ERESOURCE* Resource) {
    h_ExReleaseResourceForThreadLite(Resource, 0);
}

NTSTATUS h_ExInitializeResourceLite(_ERESOURCE* Resource) {
    if (!Resource) return STATUS_INVALID_PARAMETER;
    auto HostRes = UcPtr(Resource);
    if (!HostRes) return STATUS_INVALID_PARAMETER;
    {
        std::lock_guard<std::mutex> Lk(g_EresMutex);
        g_EresTable[(uint64_t)Resource] = HostEresourceState{};
    }
    memset(HostRes, 0, sizeof(_ERESOURCE));
    uint64_t ListUc = (uint64_t)Resource + offsetof(_ERESOURCE, SystemResourcesList);
    HostRes->SystemResourcesList.Flink = (PLIST_ENTRY)ListUc;
    HostRes->SystemResourcesList.Blink = (PLIST_ENTRY)ListUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_ExDeleteResourceLite(_ERESOURCE* Resource) {
    if (Resource) {
        {
            std::lock_guard<std::mutex> Lk(g_EresMutex);
            g_EresTable.erase((uint64_t)Resource);
        }
        g_EresCv.notify_all();
        if (auto HostRes = UcPtr(Resource)) {
            HostRes->ActiveCount = 0;
            HostRes->Flag = 0;
            HostRes->OwnerEntry.OwnerThread = 0;
            HostRes->OwnerEntry.OwnerCount = 0;
        }
    }
    return STATUS_SUCCESS;
}

ULONG h_ExIsResourceAcquiredLite(_ERESOURCE* Resource) {
    if (!Resource) return 0;
    uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    std::lock_guard<std::mutex> Lk(g_EresMutex);
    auto It = g_EresTable.find((uint64_t)Resource);
    if (It == g_EresTable.end()) return 0;
    const auto& St = It->second;
    if (St.ExclusiveCount > 0 && St.ExclusiveOwner == CurTid) return St.ExclusiveCount;
    auto SIt = St.SharedOwners.find(CurTid);
    return (SIt != St.SharedOwners.end()) ? SIt->second : 0u;
}

ULONG h_ExIsResourceAcquiredSharedLite(_ERESOURCE* Resource) {
    return h_ExIsResourceAcquiredLite(Resource);
}

BOOLEAN h_ExIsResourceAcquiredExclusiveLite(_ERESOURCE* Resource) {
    if (!Resource) return FALSE;
    uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    std::lock_guard<std::mutex> Lk(g_EresMutex);
    auto It = g_EresTable.find((uint64_t)Resource);
    if (It == g_EresTable.end()) return FALSE;
    return (It->second.ExclusiveCount > 0 && It->second.ExclusiveOwner == CurTid) ? TRUE : FALSE;
}

void h_ExConvertExclusiveToSharedLite(_ERESOURCE* Resource) {
    if (!Resource) return;
    auto HostRes = UcPtr(Resource);
    if (!HostRes) return;
    uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    bool Converted = false;
    {
        std::lock_guard<std::mutex> Lk(g_EresMutex);
        auto It = g_EresTable.find((uint64_t)Resource);
        if (It != g_EresTable.end()) {
            auto& St = It->second;
            if (St.ExclusiveCount > 0 && St.ExclusiveOwner == CurTid) {
                St.SharedOwners[CurTid] += St.ExclusiveCount;
                St.ExclusiveCount = 0;
                St.ExclusiveOwner = 0;
                SyncGuestEresourceLocked(HostRes, St);
                Converted = true;
            }
        }
    }
    if (Converted) {
        g_EresCv.notify_all();
    }
}

ULONG h_ExGetExclusiveWaiterCount(_ERESOURCE* Resource) {
    if (!Resource) return 0;
    std::lock_guard<std::mutex> Lk(g_EresMutex);
    auto It = g_EresTable.find((uint64_t)Resource);
    return (It != g_EresTable.end()) ? It->second.ExclusiveWaiters : 0u;
}

ULONG h_ExGetSharedWaiterCount(_ERESOURCE* Resource) {
    if (!Resource) return 0;
    std::lock_guard<std::mutex> Lk(g_EresMutex);
    auto It = g_EresTable.find((uint64_t)Resource);
    return (It != g_EresTable.end()) ? It->second.SharedWaiters : 0u;
}

__int64 __fastcall ExpWaitForSpinLockSharedAndAcquire(EX_SPIN_LOCK* a1)
{
    unsigned int v2;
    signed __int32 v4;
    bool v6;
    signed __int32 v7;

    v2 = 0;
    do
    {
        if (KevlarGlobal::StopRequested) break;
        v4 = *a1;
        while (v4 < 0 && !KevlarGlobal::StopRequested)
        {
            if ((v4 & 0x40000000) == 0)
            {
                v7 = _InterlockedCompareExchange(a1, v4 | 0x40000000, v4);
                v6 = v4 == v7;
                v4 = v7;
                if (!v6)
                    continue;
            }

            ++v2;
            _mm_pause();
            v4 = *a1;
        }
    } while (!KevlarGlobal::StopRequested && v4 != _InterlockedCompareExchange(a1, (v4 + 1) & 0xBFFFFFFF, v4));
    return v2;
}

__int64 __fastcall ExpWaitForSpinLockExclusiveAndAcquire(volatile LONG* a1)
{
    unsigned int v2;
    signed __int32 v4;
    signed __int32 v6;

    v2 = 0;
    do
    {
        if (KevlarGlobal::StopRequested) break;
        v4 = *a1;
        while (v4 < 0 && !KevlarGlobal::StopRequested)
        {
            if ((v4 & 0x40000000) == 0)
            {
                v6 = v4;
                v4 = _InterlockedCompareExchange(a1, v4 | 0x40000000, v4);
                if (v6 != v4)
                    continue;
            }

            ++v2;
            _mm_pause();

            v4 = *a1;
        }
    } while (!KevlarGlobal::StopRequested && _interlockedbittestandset(a1, 0x1Fu));
    return v2;
}


uint64_t  h_ExAcquireSpinLockExclusive(EX_SPIN_LOCK* SpinLock)
{
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint8_t OldIrql = UnicornEmu::GetEngineIrql(Uc);
    if (OldIrql < 2) {
        UnicornEmu::SetEngineIrql(Uc, 2 /* DISPATCH_LEVEL */);
    }

    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return OldIrql;

    __int64 v2;
    bool v3;
    unsigned __int32 v4;
    int v5;

    v5 = 0;
    if (_interlockedbittestandset(HostLock, 0x1Fu))
        v5 = ExpWaitForSpinLockExclusiveAndAcquire(HostLock);
    v2 = *(unsigned int*)HostLock;
    if ((*HostLock & 0xBFFFFFFF) != 0x80000000)
    {
        do
        {
            if (KevlarGlobal::StopRequested) break;
            if ((v2 & 0x40000000) == 0)
            {
                v4 = _InterlockedCompareExchange(HostLock, v2 | 0x40000000, v2);
                v3 = (DWORD)v2 == v4;
                v2 = v4;
                if (!v3)
                    continue;
            }
            Sleep(0);
            v2 = *(unsigned int*)HostLock;
        } while (!KevlarGlobal::StopRequested && (v2 & 0xBFFFFFFF) != 0x80000000);
    }
    return OldIrql;
}

uint64_t  h_ExAcquireSpinLockShared(EX_SPIN_LOCK* SpinLock)
{
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint8_t OldIrql = UnicornEmu::GetEngineIrql(Uc);
    if (OldIrql < 2) {
        UnicornEmu::SetEngineIrql(Uc, 2 /* DISPATCH_LEVEL */);
    }

    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (!HostLock) return OldIrql;

    _m_prefetchw((const void*)HostLock);
    int v2 = *HostLock & 0x7FFFFFFF;
    if (v2 != _InterlockedCompareExchange(HostLock, v2 + 1, v2))
        ExpWaitForSpinLockSharedAndAcquire(HostLock);
    return OldIrql;
}

void  h_ExReleaseSpinLockShared(EX_SPIN_LOCK* SpinLock, uint32_t OldIrql)
{
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) {
        _InterlockedAnd(HostLock, 0xBFFFFFFF);
        _InterlockedDecrement(HostLock);
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint8_t TargetIrql = (uint8_t)(OldIrql & 0xFu);
    UnicornEmu::SetEngineIrql(Uc, TargetIrql);
    if (TargetIrql == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
}

void  h_ExReleaseSpinLockExclusive(EX_SPIN_LOCK* SpinLock, uint32_t OldIrql)
{
    auto HostLock = SpinLock ? UcPtr(SpinLock) : nullptr;
    if (HostLock) {
        _InterlockedExchange(HostLock, 0);
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint8_t TargetIrql = (uint8_t)(OldIrql & 0xFu);
    UnicornEmu::SetEngineIrql(Uc, TargetIrql);
    if (TargetIrql == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
}

static BOOLEAN ExfAcquireRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    if (cur & 1)
        return FALSE;

    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur + 2, cur);
        if (prev == cur)
            return TRUE;
        cur = prev;
        if (cur & 1)
            return FALSE;
    }
}

static BOOLEAN ExAcquireRundownProtectionImpl(volatile LONG64* Count) {
    _mm_prefetch((const char*)Count, _MM_HINT_T0);

    LONG64 expected = *Count & ~1LL;
    if (_InterlockedCompareExchange64(Count, expected + 2, expected) == expected)
        return TRUE;

    return ExfAcquireRundownProtectionImpl(Count);
}

static void ExReleaseRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur - 2, cur);
        if (prev == cur)
            break;
        cur = prev;
    }
}

void h_ExInitializeRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (HostRef)
        _InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&HostRef->Count), 0);
}

BOOLEAN h_ExAcquireRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return FALSE;
    return ExAcquireRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

void h_ExReleaseRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return;
    ExReleaseRundownProtectionImpl(reinterpret_cast<volatile LONG64*>(&HostRef->Count));
}

void h_ExWaitForRundownProtectionRelease(_EX_RUNDOWN_REF* RunRef) {
    auto HostRef = UcPtr(RunRef);
    if (!HostRef)
        return;

    auto Count = reinterpret_cast<volatile LONG64*>(&HostRef->Count);
    LONG64 cur = *Count;
    while (!(cur & 1)) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur | 1, cur);
        if (prev == cur)
            break;
        cur = prev;
    }

    while (!KevlarGlobal::StopRequested && (*Count & ~1LL) != 0)
        _mm_pause();
}
