#include "include/common.h"
#include "ex_runonce_lists.h"
#include "api/io/io_device.h"
#include "host/config/config.h"
#include "host/providers/provider.h"
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace {

constexpr uint64_t kRunOnceStateMask = 0x3ULL;
constexpr uint64_t kRunOnceStateUninit = 0x0ULL;
constexpr uint64_t kRunOnceStatePending = 0x1ULL;
constexpr uint64_t kRunOnceStateComplete = 0x2ULL;

constexpr ULONG kRunOnceCheckOnly = 0x1u;
constexpr ULONG kRunOnceAsync = 0x2u;
constexpr ULONG kRunOnceInitFailed = 0x4u;

constexpr NTSTATUS kStatusPending = (NTSTATUS)0x00000103L;
constexpr NTSTATUS kStatusPossibleDeadlock = (NTSTATUS)0xC0000194L;

struct RunOnceHostState {
    bool IsAsync = false;
    uint64_t OwnerTid = 0;
};

// Leaf locks: never invoke guest callbacks or allocate/free pool while held.
std::mutex gInterlockedListLock;

std::mutex gRunOnceMu;
std::condition_variable gRunOnceCv;
std::unordered_map<uint64_t, RunOnceHostState> gRunOnceStates;

uc_engine* CurrentUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool ShouldAbortCurrentWait(ThreadContext* CurCtx) {
    return KevlarGlobal::StopRequested ||
           (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
}

struct ScopedGuestListLock {
    volatile LONG64* GuestLock = nullptr;
    bool UsedFallback = false;
    bool Acquired = false;

    explicit ScopedGuestListLock(PKSPIN_LOCK LockVa) {
        if (!LockVa || (((uint64_t)LockVa & 7ULL) != 0ULL)) {
            gInterlockedListLock.lock();
            UsedFallback = true;
            Acquired = true;
            return;
        }
        GuestLock = reinterpret_cast<volatile LONG64*>(
            UnicornMem::ResolveGuestToHost((uint64_t)LockVa));
        if (!GuestLock) {
            gInterlockedListLock.lock();
            UsedFallback = true;
            Acquired = true;
            return;
        }
        auto* CurCtx = UnicornThread::GetCurrent();
        uint32_t Spins = 0u;
        while (!ShouldAbortCurrentWait(CurCtx)) {
            if (_InterlockedCompareExchange64(GuestLock, 1LL, 0LL) == 0LL) {
                Acquired = true;
                return;
            }
            if (++Spins > 64u) {
                SwitchToThread();
            } else {
                _mm_pause();
            }
        }
    }

    ~ScopedGuestListLock() {
        if (!Acquired) return;
        if (UsedFallback) {
            gInterlockedListLock.unlock();
        } else if (GuestLock) {
            _InterlockedExchange64(GuestLock, 0LL);
        }
    }

    ScopedGuestListLock(const ScopedGuestListLock&) = delete;
    ScopedGuestListLock& operator=(const ScopedGuestListLock&) = delete;
};

bool ReadGuestPair(uc_engine* Uc, uint64_t Va, uint64_t& OutFlink, uint64_t& OutBlink) {
    uint64_t Pair[2] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, Va, Pair, sizeof(Pair))) return false;
    OutFlink = Pair[0];
    OutBlink = Pair[1];
    return true;
}

bool WriteGuestPair(uc_engine* Uc, uint64_t Va, uint64_t Flink, uint64_t Blink) {
    uint64_t Pair[2] = { Flink, Blink };
    return UnicornMem::WriteGuestBytes(Uc, Va, Pair, sizeof(Pair));
}

bool ReadGuestU64(uc_engine* Uc, uint64_t Va, uint64_t& OutVal) {
    return UnicornMem::ReadGuestBytes(Uc, Va, &OutVal, sizeof(OutVal));
}

bool WriteGuestU64(uc_engine* Uc, uint64_t Va, uint64_t Val) {
    return UnicornMem::WriteGuestBytes(Uc, Va, &Val, sizeof(Val));
}

// ---------- ExTryQueueWorkItem ----------

BOOLEAN h_ExTryQueueWorkItem(PVOID WorkItem, uint32_t QueueType) {
    if (!WorkItem || KevlarGlobal::StopRequested) return FALSE;
    auto* Uc = CurrentUc();
    if (!Uc) return FALSE;

    uint64_t WorkerRoutine = 0;
    if (!ReadGuestU64(Uc, (uint64_t)WorkItem + 0x10u, WorkerRoutine) || WorkerRoutine == 0) {
        return FALSE;
    }
    h_ExQueueWorkItem(WorkItem, QueueType);
    return TRUE;
}

// ---------- Interlocked Lists (no CR8/IRQL changes) ----------

PLIST_ENTRY h_ExInterlockedInsertHeadList(PLIST_ENTRY ListHead, PLIST_ENTRY ListEntry, PKSPIN_LOCK Lock) {
    if (!ListHead || !ListEntry) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    ScopedGuestListLock Guard(Lock);
    if (!Guard.Acquired) return nullptr;

    const uint64_t HeadVa = (uint64_t)ListHead;
    const uint64_t EntryVa = (uint64_t)ListEntry;
    uint64_t OldFlink = 0, OldBlink = 0;
    if (!ReadGuestPair(Uc, HeadVa, OldFlink, OldBlink)) return nullptr;
    if (!OldFlink) OldFlink = HeadVa;

    WriteGuestPair(Uc, EntryVa, OldFlink, HeadVa);
    WriteGuestU64(Uc, OldFlink + 0x08u, EntryVa);
    WriteGuestU64(Uc, HeadVa + 0x00u, EntryVa);
    return (OldFlink == HeadVa) ? nullptr : (PLIST_ENTRY)OldFlink;
}

PLIST_ENTRY h_ExInterlockedInsertTailList(PLIST_ENTRY ListHead, PLIST_ENTRY ListEntry, PKSPIN_LOCK Lock) {
    if (!ListHead || !ListEntry) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    ScopedGuestListLock Guard(Lock);
    if (!Guard.Acquired) return nullptr;

    const uint64_t HeadVa = (uint64_t)ListHead;
    const uint64_t EntryVa = (uint64_t)ListEntry;
    uint64_t OldFlink = 0, OldBlink = 0;
    if (!ReadGuestPair(Uc, HeadVa, OldFlink, OldBlink)) return nullptr;
    if (!OldBlink) OldBlink = HeadVa;

    WriteGuestPair(Uc, EntryVa, HeadVa, OldBlink);
    WriteGuestU64(Uc, OldBlink + 0x00u, EntryVa);
    WriteGuestU64(Uc, HeadVa + 0x08u, EntryVa);
    return (OldBlink == HeadVa) ? nullptr : (PLIST_ENTRY)OldBlink;
}

PLIST_ENTRY h_ExInterlockedRemoveHeadList(PLIST_ENTRY ListHead, PKSPIN_LOCK Lock) {
    if (!ListHead) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    ScopedGuestListLock Guard(Lock);
    if (!Guard.Acquired) return nullptr;

    const uint64_t HeadVa = (uint64_t)ListHead;
    uint64_t EntryVa = 0, OldBlink = 0;
    if (!ReadGuestPair(Uc, HeadVa, EntryVa, OldBlink)) return nullptr;
    if (EntryVa == 0 || EntryVa == HeadVa) return nullptr;

    uint64_t NextVa = 0, EntryBlink = 0;
    if (!ReadGuestPair(Uc, EntryVa, NextVa, EntryBlink)) return nullptr;
    if (!NextVa) NextVa = HeadVa;

    WriteGuestU64(Uc, HeadVa + 0x00u, NextVa);
    WriteGuestU64(Uc, NextVa + 0x08u, HeadVa);
    return (PLIST_ENTRY)EntryVa;
}

PSINGLE_LIST_ENTRY h_ExInterlockedPushEntryList(
    PSINGLE_LIST_ENTRY ListHead, PSINGLE_LIST_ENTRY ListEntry, PKSPIN_LOCK Lock) {
    if (!ListHead || !ListEntry) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    ScopedGuestListLock Guard(Lock);
    if (!Guard.Acquired) return nullptr;

    const uint64_t HeadVa = (uint64_t)ListHead;
    const uint64_t EntryVa = (uint64_t)ListEntry;
    uint64_t PrevFirst = 0;
    if (!ReadGuestU64(Uc, HeadVa, PrevFirst)) return nullptr;

    WriteGuestU64(Uc, EntryVa, PrevFirst);
    WriteGuestU64(Uc, HeadVa, EntryVa);
    return (PSINGLE_LIST_ENTRY)PrevFirst;
}

PSINGLE_LIST_ENTRY h_ExInterlockedPopEntryList(PSINGLE_LIST_ENTRY ListHead, PKSPIN_LOCK Lock) {
    if (!ListHead) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    ScopedGuestListLock Guard(Lock);
    if (!Guard.Acquired) return nullptr;

    const uint64_t HeadVa = (uint64_t)ListHead;
    uint64_t FirstVa = 0;
    if (!ReadGuestU64(Uc, HeadVa, FirstVa) || FirstVa == 0) return nullptr;

    uint64_t NextVa = 0;
    if (!ReadGuestU64(Uc, FirstVa, NextVa)) return nullptr;

    WriteGuestU64(Uc, HeadVa, NextVa);
    return (PSINGLE_LIST_ENTRY)FirstVa;
}

// ---------- RtlRunOnce ----------

void h_RtlRunOnceInitialize(PVOID RunOnce) {
    if (!RunOnce) return;
    auto* Uc = CurrentUc();
    if (!Uc) return;
    const uint64_t Key = (uint64_t)RunOnce;
    {
        std::lock_guard<std::mutex> Lk(gRunOnceMu);
        WriteGuestU64(Uc, Key, kRunOnceStateUninit);
        gRunOnceStates.erase(Key);
    }
    gRunOnceCv.notify_all();
}

NTSTATUS h_RtlRunOnceBeginInitialize(PVOID RunOnce, ULONG Flags, PVOID* Context) {
    if (!RunOnce) return STATUS_INVALID_PARAMETER;
    if ((Flags & ~(kRunOnceCheckOnly | kRunOnceAsync)) != 0u) return STATUS_INVALID_PARAMETER;
    if ((Flags & (kRunOnceCheckOnly | kRunOnceAsync)) == (kRunOnceCheckOnly | kRunOnceAsync)) {
        return STATUS_INVALID_PARAMETER;
    }

    auto* Uc = CurrentUc();
    if (!Uc) return STATUS_INVALID_PARAMETER;

    const bool CheckOnly = (Flags & kRunOnceCheckOnly) != 0u;
    const bool Async = (Flags & kRunOnceAsync) != 0u;
    const uint64_t Key = (uint64_t)RunOnce;
    const uint64_t CurTid = UnicornThread::GetCurrentEthreadUc();
    auto* CurCtx = UnicornThread::GetCurrent();

    std::unique_lock<std::mutex> Lk(gRunOnceMu);
    for (;;) {
        uint64_t CurVal = 0;
        if (!ReadGuestU64(Uc, Key, CurVal)) {
            return STATUS_INVALID_PARAMETER;
        }
        const uint64_t State = CurVal & kRunOnceStateMask;

        if (State == kRunOnceStateComplete) {
            uint64_t CtxVal = CurVal & ~kRunOnceStateMask;
            Lk.unlock();
            if (Context) {
                WriteGuestU64(Uc, (uint64_t)Context, CtxVal);
            }
            return STATUS_SUCCESS;
        }
        if (CheckOnly) {
            return STATUS_UNSUCCESSFUL;
        }
        if (State == kRunOnceStateUninit) {
            if (!WriteGuestU64(Uc, Key, kRunOnceStatePending)) {
                return STATUS_INVALID_PARAMETER;
            }
            gRunOnceStates[Key] = RunOnceHostState{ Async, Async ? 0ULL : CurTid };
            return kStatusPending;
        }
        if (State == kRunOnceStatePending) {
            auto It = gRunOnceStates.find(Key);
            if (It == gRunOnceStates.end()) {
                gRunOnceStates[Key] = RunOnceHostState{ false, 0ULL };
                It = gRunOnceStates.find(Key);
            }
            if (Async != It->second.IsAsync) {
                return STATUS_INVALID_PARAMETER;
            }
            if (Async) {
                return kStatusPending;
            }
            if (It->second.OwnerTid != 0ULL && It->second.OwnerTid == CurTid) {
                return kStatusPossibleDeadlock;
            }
            if (ShouldAbortCurrentWait(CurCtx)) {
                return STATUS_UNSUCCESSFUL;
            }
            gRunOnceCv.wait_for(Lk, std::chrono::milliseconds(25));
            continue;
        }
        return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS h_RtlRunOnceComplete(PVOID RunOnce, ULONG Flags, PVOID Context) {
    if (!RunOnce) return STATUS_INVALID_PARAMETER;
    if ((Flags & ~(kRunOnceAsync | kRunOnceInitFailed)) != 0u) return STATUS_INVALID_PARAMETER;

    auto* Uc = CurrentUc();
    if (!Uc) return STATUS_INVALID_PARAMETER;

    const bool Async = (Flags & kRunOnceAsync) != 0u;
    const bool Failed = (Flags & kRunOnceInitFailed) != 0u;
    const uint64_t Key = (uint64_t)RunOnce;
    const uint64_t CtxVa = (uint64_t)Context;
    bool Notify = false;
    NTSTATUS Result = STATUS_SUCCESS;

    {
        std::lock_guard<std::mutex> Lk(gRunOnceMu);
        uint64_t CurVal = 0;
        if (!ReadGuestU64(Uc, Key, CurVal)) {
            return STATUS_INVALID_PARAMETER;
        }
        const uint64_t State = CurVal & kRunOnceStateMask;
        if (State == kRunOnceStateComplete) {
            return Async ? STATUS_UNSUCCESSFUL : STATUS_INVALID_PARAMETER;
        }
        if (State != kRunOnceStatePending) {
            return STATUS_INVALID_PARAMETER;
        }

        auto It = gRunOnceStates.find(Key);
        if (It != gRunOnceStates.end() && Async != It->second.IsAsync) {
            return STATUS_INVALID_PARAMETER;
        }

        if (Failed) {
            WriteGuestU64(Uc, Key, kRunOnceStateUninit);
            gRunOnceStates.erase(Key);
            Notify = true;
            Result = STATUS_SUCCESS;
        } else if ((CtxVa & kRunOnceStateMask) != 0ULL) {
            // Unaligned context: reset pending state in sync mode so waiters never wedge.
            if (!Async) {
                WriteGuestU64(Uc, Key, kRunOnceStateUninit);
                gRunOnceStates.erase(Key);
                Notify = true;
            }
            Result = STATUS_INVALID_PARAMETER;
        } else {
            WriteGuestU64(Uc, Key, (CtxVa & ~kRunOnceStateMask) | kRunOnceStateComplete);
            gRunOnceStates.erase(Key);
            Notify = true;
            Result = STATUS_SUCCESS;
        }
    }

    if (Notify) {
        gRunOnceCv.notify_all();
    }
    return Result;
}

NTSTATUS h_RtlRunOnceExecuteOnce(PVOID RunOnce, PVOID InitFn, PVOID Parameter, PVOID* Context) {
    if (!RunOnce || !InitFn) return STATUS_INVALID_PARAMETER;

    NTSTATUS St = h_RtlRunOnceBeginInitialize(RunOnce, 0u, Context);
    if (St != kStatusPending) {
        return St;
    }

    // Invoke guest InitFn strictly outside all locks.
    auto* Uc = CurrentUc();
    if (!Uc) {
        h_RtlRunOnceComplete(RunOnce, kRunOnceInitFailed, nullptr);
        return STATUS_UNSUCCESSFUL;
    }

    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(Uc, 8u, 'cnOR');
    if (!ScratchUc) {
        h_RtlRunOnceComplete(RunOnce, kRunOnceInitFailed, nullptr);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    uint64_t Zero = 0;
    WriteGuestU64(Uc, ScratchUc, Zero);

    uint64_t RetRax = 0;
    const uint8_t CurIrql = UnicornEmu::GetEngineIrql(Uc);
    const bool OkCall = UnicornEmu::InvokeGuestFunction(
        (uint64_t)InitFn,
        (uint64_t)RunOnce,
        (uint64_t)Parameter,
        ScratchUc,
        0,
        3,
        &RetRax,
        CurIrql);

    uint64_t OutCtx = 0;
    ReadGuestU64(Uc, ScratchUc, OutCtx);
    UnicornMem::FreePool(Uc, ScratchUc);

    if (!OkCall || static_cast<uint32_t>(RetRax) == 0u) {
        h_RtlRunOnceComplete(RunOnce, kRunOnceInitFailed, nullptr);
        return STATUS_UNSUCCESSFUL;
    }

    NTSTATUS CompleteSt = h_RtlRunOnceComplete(RunOnce, 0u, (PVOID)OutCtx);
    if (CompleteSt != STATUS_SUCCESS) {
        h_RtlRunOnceComplete(RunOnce, kRunOnceInitFailed, nullptr);
        return CompleteSt;
    }
    if (Context) {
        WriteGuestU64(Uc, (uint64_t)Context, OutCtx);
    }
    return STATUS_SUCCESS;
}

} // namespace

void ExRunOnceLists::RegisterExports() {
    Provider::AddFuncImpl("ExTryQueueWorkItem", h_ExTryQueueWorkItem);

    Provider::AddFuncImpl("ExInterlockedInsertHeadList", h_ExInterlockedInsertHeadList);
    Provider::AddFuncImpl("ExInterlockedInsertTailList", h_ExInterlockedInsertTailList);
    Provider::AddFuncImpl("ExInterlockedRemoveHeadList", h_ExInterlockedRemoveHeadList);
    Provider::AddFuncImpl("ExInterlockedPushEntryList", h_ExInterlockedPushEntryList);
    Provider::AddFuncImpl("ExInterlockedPopEntryList", h_ExInterlockedPopEntryList);

    Provider::AddFuncImpl("RtlRunOnceInitialize", h_RtlRunOnceInitialize);
    Provider::AddFuncImpl("RtlRunOnceBeginInitialize", h_RtlRunOnceBeginInitialize);
    Provider::AddFuncImpl("RtlRunOnceComplete", h_RtlRunOnceComplete);
    Provider::AddFuncImpl("RtlRunOnceExecuteOnce", h_RtlRunOnceExecuteOnce);
}

void ExRunOnceLists::ResetAll() {
    {
        std::lock_guard<std::mutex> Lk(gRunOnceMu);
        gRunOnceStates.clear();
    }
    gRunOnceCv.notify_all();
}
