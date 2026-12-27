#include "include/common.h"
#include "ex_rundown_queue.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_misc.h"
#include "core/debug/gdb_stub.h"
#include "core/exec/timing_spoof.h"
#include "host/config/config.h"
#include "host/providers/provider.h"
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>

namespace {

constexpr LONG64 kExRundownActive = 1LL;
constexpr uint64_t kExRundownCountInc = 2ULL;
constexpr uint32_t kCacheAwareSlotStride = 64u;
constexpr uint32_t kMaxCacheAwareCpus = 256u;

struct KevlarRundownCacheAware {
    uint64_t RunRefs;     // +0x00: guest VA of per-CPU _EX_RUNDOWN_REF slots
    uint64_t PoolToFree;  // +0x08: guest VA to free (0 for caller-allocated)
    uint32_t RunRefSize;  // +0x10: stride in bytes per slot (64)
    uint32_t Number;      // +0x14: number of slots
};
static_assert(sizeof(KevlarRundownCacheAware) == 0x18, "KevlarRundownCacheAware must be 0x18 bytes");
static_assert(offsetof(KevlarRundownCacheAware, RunRefs) == 0x00, "RunRefs offset must be 0x00");
static_assert(offsetof(KevlarRundownCacheAware, PoolToFree) == 0x08, "PoolToFree offset must be 0x08");
static_assert(offsetof(KevlarRundownCacheAware, RunRefSize) == 0x10, "RunRefSize offset must be 0x10");
static_assert(offsetof(KevlarRundownCacheAware, Number) == 0x14, "Number offset must be 0x14");

struct KevlarGuestKQueue {
    uint8_t Type;              // +0x00 (= 4)
    uint8_t Abandoned;         // +0x01
    uint8_t QueueSize;         // +0x02 (= 0x10)
    uint8_t Reserved;          // +0x03
    int32_t SignalState;       // +0x04
    LIST_ENTRY WaitListHead;   // +0x08
    LIST_ENTRY EntryListHead;  // +0x18
    uint32_t CurrentCount;     // +0x28
    uint32_t MaximumCount;     // +0x2C
    LIST_ENTRY ThreadListHead; // +0x30
};
static_assert(sizeof(KevlarGuestKQueue) == 0x40, "KevlarGuestKQueue must be 0x40 bytes");
static_assert(offsetof(KevlarGuestKQueue, Type) == 0x00, "Type offset must be 0x00");
static_assert(offsetof(KevlarGuestKQueue, Abandoned) == 0x01, "Abandoned offset must be 0x01");
static_assert(offsetof(KevlarGuestKQueue, QueueSize) == 0x02, "QueueSize offset must be 0x02");
static_assert(offsetof(KevlarGuestKQueue, SignalState) == 0x04, "SignalState offset must be 0x04");
static_assert(offsetof(KevlarGuestKQueue, WaitListHead) == 0x08, "WaitListHead offset must be 0x08");
static_assert(offsetof(KevlarGuestKQueue, EntryListHead) == 0x18, "EntryListHead offset must be 0x18");
static_assert(offsetof(KevlarGuestKQueue, CurrentCount) == 0x28, "CurrentCount offset must be 0x28");
static_assert(offsetof(KevlarGuestKQueue, MaximumCount) == 0x2C, "MaximumCount offset must be 0x2C");
static_assert(offsetof(KevlarGuestKQueue, ThreadListHead) == 0x30, "ThreadListHead offset must be 0x30");

struct KQueueHostState {
    bool Rundown = false;
};

// Leaf locks: never invoke guest callbacks or allocate/free pool while held.
std::mutex gRundownMu;
std::condition_variable gRundownCv;

std::mutex gKQueueMu;
std::condition_variable gKQueueCv;
std::unordered_map<uint64_t, KQueueHostState> gKQueueStates;

uc_engine* CurrentUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool ShouldAbortCurrentWait(ThreadContext* CurCtx) {
    return KevlarGlobal::StopRequested ||
           (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire));
}

uint32_t GetEffectiveCpuCount() {
    uint32_t N = KevlarGlobal::GetVirtualProcessorCount();
    if (N == 0u) return 1u;
    if (N > kMaxCacheAwareCpus) return kMaxCacheAwareCpus;
    return N;
}

volatile LONG64* ResolveSlotHostPtr(uint64_t SlotVa) {
    if ((SlotVa & 7ULL) != 0ULL) return nullptr;
    return reinterpret_cast<volatile LONG64*>(UnicornMem::ResolveGuestToHost(SlotVa));
}

bool WriteZeroBytesPageSafe(uc_engine* Uc, uint64_t StartVa, size_t ByteCount) {
    uint8_t Zeros[64] = {};
    size_t Done = 0;
    while (Done < ByteCount) {
        size_t Chunk = ByteCount - Done;
        if (Chunk > sizeof(Zeros)) Chunk = sizeof(Zeros);
        if (!UnicornMem::WriteGuestBytes(Uc, StartVa + Done, Zeros, Chunk))
            return false;
        Done += Chunk;
    }
    return true;
}

// ---------- Standard Rundown Protection ----------

void h_ExInitializeRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    if (!RunRef) return;
    if (auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef)) {
        _InterlockedExchange64(Slot, 0LL);
    }
}

void h_ExReInitializeRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    if (!RunRef) return;
    if (auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef)) {
        std::lock_guard<std::mutex> Lk(gRundownMu);
        _InterlockedExchange64(Slot, 0LL);
    }
    gRundownCv.notify_all();
}

BOOLEAN h_ExAcquireRundownProtectionEx(_EX_RUNDOWN_REF* RunRef, ULONG Count) {
    if (!RunRef) return FALSE;
    auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef);
    if (!Slot) return FALSE;
    if (Count == 0u) {
        return ((*Slot & kExRundownActive) == 0LL) ? TRUE : FALSE;
    }
    if ((uint64_t)Count > (static_cast<uint64_t>((std::numeric_limits<LONG64>::max)()) / kExRundownCountInc)) {
        return FALSE;
    }
    const LONG64 Add = static_cast<LONG64>(kExRundownCountInc * (uint64_t)Count);
    for (;;) {
        LONG64 Cur = *Slot;
        if ((Cur & kExRundownActive) != 0LL) {
            return FALSE;
        }
        if (Cur > ((std::numeric_limits<LONG64>::max)() - Add)) {
            return FALSE;
        }
        if (_InterlockedCompareExchange64(Slot, Cur + Add, Cur) == Cur) {
            return TRUE;
        }
    }
}

BOOLEAN h_ExAcquireRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    return h_ExAcquireRundownProtectionEx(RunRef, 1u);
}

void h_ExReleaseRundownProtectionEx(_EX_RUNDOWN_REF* RunRef, ULONG Count) {
    if (!RunRef || Count == 0u) return;
    auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef);
    if (!Slot) return;

    const uint64_t Sub = kExRundownCountInc * (uint64_t)Count;
    LONG64 NewVal = 0LL;
    for (;;) {
        LONG64 Cur = *Slot;
        const uint64_t RefBits = static_cast<uint64_t>(Cur) & ~1ULL;
        const LONG64 ActiveBit = Cur & kExRundownActive;
        // Single-slot underflow guard: clamp to (Cur & 1LL) instead of wrapping negative.
        NewVal = (RefBits < Sub)
            ? ActiveBit
            : (static_cast<LONG64>(RefBits - Sub) | ActiveBit);
        if (_InterlockedCompareExchange64(Slot, NewVal, Cur) == Cur) {
            break;
        }
    }
    if (NewVal == kExRundownActive) {
        {
            std::lock_guard<std::mutex> Lk(gRundownMu);
        }
        gRundownCv.notify_all();
    }
}

void h_ExReleaseRundownProtection(_EX_RUNDOWN_REF* RunRef) {
    h_ExReleaseRundownProtectionEx(RunRef, 1u);
}

void h_ExWaitForRundownProtectionRelease(_EX_RUNDOWN_REF* RunRef) {
    if (!RunRef) return;
    auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef);
    if (!Slot) return;

    LONG64 Cur = *Slot;
    while ((Cur & kExRundownActive) == 0LL) {
        LONG64 Prev = _InterlockedCompareExchange64(Slot, Cur | kExRundownActive, Cur);
        if (Prev == Cur) {
            Cur |= kExRundownActive;
            break;
        }
        Cur = Prev;
    }
    if ((static_cast<uint64_t>(Cur) & ~1ULL) == 0ULL) {
        return;
    }

    auto* CurCtx = UnicornThread::GetCurrent();
    std::unique_lock<std::mutex> Lk(gRundownMu);
    while (!ShouldAbortCurrentWait(CurCtx) &&
           (static_cast<uint64_t>(*Slot) & ~1ULL) != 0ULL) {
        gRundownCv.wait_for(Lk, std::chrono::milliseconds(25));
    }
}

void h_ExRundownCompleted(_EX_RUNDOWN_REF* RunRef) {
    if (!RunRef) return;
    auto* Slot = ResolveSlotHostPtr((uint64_t)RunRef);
    if (!Slot) return;
    {
        std::lock_guard<std::mutex> Lk(gRundownMu);
        _InterlockedExchange64(Slot, kExRundownActive);
    }
    gRundownCv.notify_all();
}

// ---------- Cache-Aware Rundown Protection ----------

bool ReadCacheAwareHeader(uc_engine* Uc, uint64_t ObjVa, KevlarRundownCacheAware& Out) {
    if (!ObjVa) return false;
    return UnicornMem::ReadGuestBytes(Uc, ObjVa, &Out, sizeof(Out));
}

bool TryGetCacheAwareSlotVa(const KevlarRundownCacheAware& Hdr, uint32_t Idx, uint64_t& OutSlotVa) {
    OutSlotVa = 0;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t) || Idx >= Hdr.Number) {
        return false;
    }
    const uint64_t Off = static_cast<uint64_t>(Idx) * static_cast<uint64_t>(Hdr.RunRefSize);
    if (Hdr.RunRefs > (std::numeric_limits<uint64_t>::max)() - Off) {
        return false;
    }
    const uint64_t SlotVa = Hdr.RunRefs + Off;
    if ((SlotVa & 7ULL) != 0ULL) {
        return false;
    }
    OutSlotVa = SlotVa;
    return true;
}

int64_t SumCacheAwareSlots(const KevlarRundownCacheAware& Hdr) {
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return 0;
    }
    int64_t Total = 0;
    for (uint32_t I = 0; I < Hdr.Number; ++I) {
        uint64_t SlotVa = 0;
        if (!TryGetCacheAwareSlotVa(Hdr, I, SlotVa)) continue;
        if (auto* Slot = ResolveSlotHostPtr(SlotVa)) {
            uint64_t Raw = static_cast<uint64_t>(*Slot);
            Total += static_cast<int64_t>(Raw & ~1ULL);
        }
    }
    return Total;
}

ULONG h_ExSizeOfRundownProtectionCacheAware() {
    return 0x18u + kCacheAwareSlotStride + GetEffectiveCpuCount() * kCacheAwareSlotStride;
}

void h_ExInitializeRundownProtectionCacheAware(PVOID RunRefCacheAware, SIZE_T RunRefSize) {
    if (!RunRefCacheAware || RunRefSize < sizeof(KevlarRundownCacheAware)) return;
    auto* Uc = CurrentUc();
    if (!Uc) return;

    const uint64_t BaseVa = (uint64_t)RunRefCacheAware;
    const size_t Avail = RunRefSize - sizeof(KevlarRundownCacheAware);
    uint64_t SlotsStartVa = (BaseVa + sizeof(KevlarRundownCacheAware) + (kCacheAwareSlotStride - 1u)) &
                            ~(uint64_t)(kCacheAwareSlotStride - 1u);
    uint64_t UsedPad = SlotsStartVa - (BaseVa + sizeof(KevlarRundownCacheAware));
    uint32_t Stride = kCacheAwareSlotStride;
    uint32_t NumSlots = 0u;
    if (Avail > UsedPad) {
        NumSlots = (uint32_t)((Avail - UsedPad) / kCacheAwareSlotStride);
    }
    const uint32_t MaxCpus = GetEffectiveCpuCount();
    if (NumSlots > MaxCpus) NumSlots = MaxCpus;
    if (NumSlots == 0u && Avail >= sizeof(uint64_t)) {
        SlotsStartVa = BaseVa + sizeof(KevlarRundownCacheAware);
        Stride = (uint32_t)sizeof(uint64_t);
        NumSlots = 1u;
    }

    if (!WriteZeroBytesPageSafe(Uc, BaseVa, RunRefSize)) return;

    KevlarRundownCacheAware Hdr{};
    Hdr.RunRefs = SlotsStartVa;
    Hdr.PoolToFree = 0;
    Hdr.RunRefSize = Stride;
    Hdr.Number = NumSlots;
    UnicornMem::WriteGuestBytes(Uc, BaseVa, &Hdr, sizeof(Hdr));
}

PVOID h_ExAllocateCacheAwareRundownProtection(uint32_t PoolType, ULONG PoolTag) {
    (void)PoolType;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    const ULONG Sz = h_ExSizeOfRundownProtectionCacheAware();
    uint64_t Addr = UnicornMem::AllocatePoolWithTag(Uc, Sz, PoolTag ? PoolTag : 'arCE');
    if (!Addr) return nullptr;

    h_ExInitializeRundownProtectionCacheAware((PVOID)Addr, Sz);
    KevlarRundownCacheAware Hdr{};
    if (ReadCacheAwareHeader(Uc, Addr, Hdr)) {
        Hdr.PoolToFree = Addr;
        UnicornMem::WriteGuestBytes(Uc, Addr, &Hdr, sizeof(Hdr));
    }
    return (PVOID)Addr;
}

void h_ExFreeCacheAwareRundownProtection(PVOID RunRefCacheAware) {
    if (!RunRefCacheAware) return;
    auto* Uc = CurrentUc();
    if (!Uc) return;
    KevlarRundownCacheAware Hdr{};
    if (!ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr) || Hdr.PoolToFree == 0) {
        return;
    }
    const uint64_t FreeVa = Hdr.PoolToFree;
    bool CanFree = false;
    {
        std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
        auto It = UnicornMem::Allocations.find(FreeVa);
        CanFree = (It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr);
    }
    if (CanFree) {
        UnicornMem::FreePool(Uc, FreeVa);
    }
}

void h_ExReInitializeRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    if (!RunRefCacheAware) return;
    auto* Uc = CurrentUc();
    KevlarRundownCacheAware Hdr{};
    if (!Uc || !ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr)) return;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return;
    }

    {
        std::lock_guard<std::mutex> Lk(gRundownMu);
        for (uint32_t I = 0; I < Hdr.Number; ++I) {
            uint64_t SlotVa = 0;
            if (!TryGetCacheAwareSlotVa(Hdr, I, SlotVa)) continue;
            if (auto* Slot = ResolveSlotHostPtr(SlotVa)) {
                _InterlockedExchange64(Slot, 0LL);
            }
        }
    }
    gRundownCv.notify_all();
}

BOOLEAN h_ExAcquireRundownProtectionCacheAwareEx(PVOID RunRefCacheAware, ULONG Count) {
    if (!RunRefCacheAware) return FALSE;
    auto* Uc = CurrentUc();
    KevlarRundownCacheAware Hdr{};
    if (!Uc || !ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr)) return FALSE;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return FALSE;
    }

    const uint32_t Idx = h_KeGetCurrentProcessorNumber() % Hdr.Number;
    uint64_t SlotVa = 0;
    if (!TryGetCacheAwareSlotVa(Hdr, Idx, SlotVa)) return FALSE;
    auto* Slot = ResolveSlotHostPtr(SlotVa);
    if (!Slot) return FALSE;

    if (Count == 0u) {
        return ((*Slot & kExRundownActive) == 0LL) ? TRUE : FALSE;
    }
    const uint64_t Add = kExRundownCountInc * (uint64_t)Count;
    for (;;) {
        LONG64 Cur = *Slot;
        if ((Cur & kExRundownActive) != 0LL) {
            return FALSE;
        }
        LONG64 Next = static_cast<LONG64>(static_cast<uint64_t>(Cur) + Add);
        if (_InterlockedCompareExchange64(Slot, Next, Cur) == Cur) {
            return TRUE;
        }
    }
}

BOOLEAN h_ExAcquireRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    return h_ExAcquireRundownProtectionCacheAwareEx(RunRefCacheAware, 1u);
}

void h_ExReleaseRundownProtectionCacheAwareEx(PVOID RunRefCacheAware, ULONG Count) {
    if (!RunRefCacheAware || Count == 0u) return;
    auto* Uc = CurrentUc();
    KevlarRundownCacheAware Hdr{};
    if (!Uc || !ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr)) return;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return;
    }

    const uint32_t Idx = h_KeGetCurrentProcessorNumber() % Hdr.Number;
    uint64_t SlotVa = 0;
    if (!TryGetCacheAwareSlotVa(Hdr, Idx, SlotVa)) return;
    auto* Slot = ResolveSlotHostPtr(SlotVa);
    if (!Slot) return;

    // Cross-CPU release MUST use signed two's-complement subtract (2 * Count), never per-slot clamp.
    const uint64_t Sub = kExRundownCountInc * (uint64_t)Count;
    LONG64 OldVal = 0LL;
    for (;;) {
        LONG64 Cur = *Slot;
        LONG64 Next = static_cast<LONG64>(static_cast<uint64_t>(Cur) - Sub);
        if (_InterlockedCompareExchange64(Slot, Next, Cur) == Cur) {
            OldVal = Cur;
            break;
        }
    }
    if ((OldVal & kExRundownActive) != 0LL) {
        {
            std::lock_guard<std::mutex> Lk(gRundownMu);
        }
        gRundownCv.notify_all();
    }
}

void h_ExReleaseRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    h_ExReleaseRundownProtectionCacheAwareEx(RunRefCacheAware, 1u);
}

void h_ExWaitForRundownProtectionReleaseCacheAware(PVOID RunRefCacheAware) {
    if (!RunRefCacheAware) return;
    auto* Uc = CurrentUc();
    KevlarRundownCacheAware Hdr{};
    if (!Uc || !ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr)) return;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return;
    }

    for (uint32_t I = 0; I < Hdr.Number; ++I) {
        uint64_t SlotVa = 0;
        if (!TryGetCacheAwareSlotVa(Hdr, I, SlotVa)) continue;
        if (auto* Slot = ResolveSlotHostPtr(SlotVa)) {
            _InterlockedOr64(Slot, kExRundownActive);
        }
    }
    if (SumCacheAwareSlots(Hdr) == 0) {
        return;
    }

    auto* CurCtx = UnicornThread::GetCurrent();
    std::unique_lock<std::mutex> Lk(gRundownMu);
    while (!ShouldAbortCurrentWait(CurCtx) && SumCacheAwareSlots(Hdr) != 0) {
        gRundownCv.wait_for(Lk, std::chrono::milliseconds(25));
    }
}

void h_ExRundownCompletedCacheAware(PVOID RunRefCacheAware) {
    if (!RunRefCacheAware) return;
    auto* Uc = CurrentUc();
    KevlarRundownCacheAware Hdr{};
    if (!Uc || !ReadCacheAwareHeader(Uc, (uint64_t)RunRefCacheAware, Hdr)) return;
    if (!Hdr.RunRefs || Hdr.Number == 0u || Hdr.Number > kMaxCacheAwareCpus ||
        Hdr.RunRefSize < sizeof(uint64_t)) {
        return;
    }

    {
        std::lock_guard<std::mutex> Lk(gRundownMu);
        for (uint32_t I = 0; I < Hdr.Number; ++I) {
            uint64_t SlotVa = 0;
            if (!TryGetCacheAwareSlotVa(Hdr, I, SlotVa)) continue;
            if (auto* Slot = ResolveSlotHostPtr(SlotVa)) {
                _InterlockedExchange64(Slot, kExRundownActive);
            }
        }
    }
    gRundownCv.notify_all();
}

// ---------- _KQUEUE Helpers ----------

bool ReadGuestListEntry(uc_engine* Uc, uint64_t Va, uint64_t& OutFlink, uint64_t& OutBlink) {
    uint64_t Pair[2] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, Va, Pair, sizeof(Pair))) return false;
    OutFlink = Pair[0];
    OutBlink = Pair[1];
    return true;
}

bool WriteGuestListEntry(uc_engine* Uc, uint64_t Va, uint64_t Flink, uint64_t Blink) {
    uint64_t Pair[2] = { Flink, Blink };
    return UnicornMem::WriteGuestBytes(Uc, Va, Pair, sizeof(Pair));
}

bool WriteGuestU64(uc_engine* Uc, uint64_t Va, uint64_t Val) {
    return UnicornMem::WriteGuestBytes(Uc, Va, &Val, sizeof(Val));
}

bool IsGuestListEmpty(uc_engine* Uc, uint64_t HeadVa) {
    uint64_t Flink = 0, Blink = 0;
    if (!ReadGuestListEntry(Uc, HeadVa, Flink, Blink)) return true;
    return (Flink == 0 || Flink == HeadVa);
}

bool GuestInsertTailList(uc_engine* Uc, uint64_t HeadVa, uint64_t EntryVa) {
    uint64_t HeadFlink = 0, HeadBlink = 0;
    if (!ReadGuestListEntry(Uc, HeadVa, HeadFlink, HeadBlink)) return false;
    if (!HeadBlink) HeadBlink = HeadVa;
    if (!WriteGuestListEntry(Uc, EntryVa, HeadVa, HeadBlink)) return false;
    if (!WriteGuestU64(Uc, HeadBlink + 0x00, EntryVa)) return false;
    return WriteGuestU64(Uc, HeadVa + 0x08, EntryVa);
}

bool GuestInsertHeadList(uc_engine* Uc, uint64_t HeadVa, uint64_t EntryVa) {
    uint64_t HeadFlink = 0, HeadBlink = 0;
    if (!ReadGuestListEntry(Uc, HeadVa, HeadFlink, HeadBlink)) return false;
    if (!HeadFlink) HeadFlink = HeadVa;
    if (!WriteGuestListEntry(Uc, EntryVa, HeadFlink, HeadVa)) return false;
    if (!WriteGuestU64(Uc, HeadFlink + 0x08, EntryVa)) return false;
    return WriteGuestU64(Uc, HeadVa + 0x00, EntryVa);
}

bool GuestRemoveHeadList(uc_engine* Uc, uint64_t HeadVa, uint64_t& OutEntryVa) {
    OutEntryVa = 0;
    uint64_t EntryVa = 0, HeadBlink = 0;
    if (!ReadGuestListEntry(Uc, HeadVa, EntryVa, HeadBlink)) return false;
    if (EntryVa == 0 || EntryVa == HeadVa) return false;

    uint64_t NextVa = 0, EntryBlink = 0;
    if (!ReadGuestListEntry(Uc, EntryVa, NextVa, EntryBlink)) return false;
    if (!NextVa) NextVa = HeadVa;

    if (!WriteGuestU64(Uc, HeadVa + 0x00, NextVa)) return false;
    if (!WriteGuestU64(Uc, NextVa + 0x08, HeadVa)) return false;
    OutEntryVa = EntryVa;
    return true;
}

LONG InsertQueueCommon(PVOID Queue, PVOID Entry, bool AtHead) {
    if (!Queue || !Entry) return 0;
    auto* Uc = CurrentUc();
    if (!Uc) return 0;

    const uint64_t QueueVa = (uint64_t)Queue;
    const uint64_t EntryVa = (uint64_t)Entry;
    const uint64_t EntryHeadVa = QueueVa + offsetof(KevlarGuestKQueue, EntryListHead);
    LONG PrevSignal = 0;
    bool Inserted = false;

    {
        std::lock_guard<std::mutex> Lk(gKQueueMu);
        KevlarGuestKQueue Q{};
        if (!UnicornMem::ReadGuestBytes(Uc, QueueVa, &Q, sizeof(Q))) return 0;
        PrevSignal = Q.SignalState;

        auto& St = gKQueueStates[QueueVa];
        if (!St.Rundown && Q.Abandoned == 0) {
            Inserted = AtHead
                ? GuestInsertHeadList(Uc, EntryHeadVa, EntryVa)
                : GuestInsertTailList(Uc, EntryHeadVa, EntryVa);
            if (Inserted) {
                int32_t NewSignal = PrevSignal + 1;
                UnicornMem::WriteGuestBytes(
                    Uc, QueueVa + offsetof(KevlarGuestKQueue, SignalState), &NewSignal, sizeof(NewSignal));
            }
        }
    }
    if (Inserted) {
        gKQueueCv.notify_all();
    }
    return PrevSignal;
}

void h_KeInitializeQueue(PVOID Queue, ULONG Count) {
    if (!Queue) return;
    auto* Uc = CurrentUc();
    if (!Uc) return;

    const uint64_t QueueVa = (uint64_t)Queue;
    KevlarGuestKQueue Q{};
    Q.Type = 4u;
    Q.Abandoned = 0u;
    Q.QueueSize = 0x10u;
    Q.SignalState = 0;
    Q.WaitListHead.Flink = (PLIST_ENTRY)(QueueVa + offsetof(KevlarGuestKQueue, WaitListHead));
    Q.WaitListHead.Blink = Q.WaitListHead.Flink;
    Q.EntryListHead.Flink = (PLIST_ENTRY)(QueueVa + offsetof(KevlarGuestKQueue, EntryListHead));
    Q.EntryListHead.Blink = Q.EntryListHead.Flink;
    Q.CurrentCount = 0u;
    Q.MaximumCount = (Count == 0u) ? GetEffectiveCpuCount() : Count;
    Q.ThreadListHead.Flink = (PLIST_ENTRY)(QueueVa + offsetof(KevlarGuestKQueue, ThreadListHead));
    Q.ThreadListHead.Blink = Q.ThreadListHead.Flink;

    {
        std::lock_guard<std::mutex> Lk(gKQueueMu);
        UnicornMem::WriteGuestBytes(Uc, QueueVa, &Q, sizeof(Q));
        gKQueueStates[QueueVa] = KQueueHostState{};
    }
}

LONG h_KeInsertQueue(PVOID Queue, PVOID Entry) {
    return InsertQueueCommon(Queue, Entry, false);
}

LONG h_KeInsertHeadQueue(PVOID Queue, PVOID Entry) {
    return InsertQueueCommon(Queue, Entry, true);
}

LONG h_KeReadStateQueue(PVOID Queue) {
    if (!Queue) return 0;
    auto* Uc = CurrentUc();
    if (!Uc) return 0;
    int32_t SignalState = 0;
    std::lock_guard<std::mutex> Lk(gKQueueMu);
    if (!UnicornMem::ReadGuestBytes(
            Uc, (uint64_t)Queue + offsetof(KevlarGuestKQueue, SignalState), &SignalState, sizeof(SignalState))) {
        return 0;
    }
    return SignalState;
}

PVOID h_KeRundownQueue(PVOID Queue) {
    if (!Queue) return nullptr;
    auto* Uc = CurrentUc();
    if (!Uc) return nullptr;

    const uint64_t QueueVa = (uint64_t)Queue;
    const uint64_t EntryHeadVa = QueueVa + offsetof(KevlarGuestKQueue, EntryListHead);
    uint64_t DetachedHead = 0;

    {
        std::lock_guard<std::mutex> Lk(gKQueueMu);
        auto& St = gKQueueStates[QueueVa];
        St.Rundown = true;

        uint8_t Abandoned = 1u;
        int32_t ZeroSig = 0;
        UnicornMem::WriteGuestBytes(
            Uc, QueueVa + offsetof(KevlarGuestKQueue, Abandoned), &Abandoned, sizeof(Abandoned));
        UnicornMem::WriteGuestBytes(
            Uc, QueueVa + offsetof(KevlarGuestKQueue, SignalState), &ZeroSig, sizeof(ZeroSig));

        uint64_t First = 0, Last = 0;
        if (ReadGuestListEntry(Uc, EntryHeadVa, First, Last) && First != 0 && First != EntryHeadVa) {
            if (!Last) Last = First;
            // Detach entries into a circular doubly-linked list WITHOUT the queue sentinel.
            WriteGuestU64(Uc, Last + 0x00, First);
            WriteGuestU64(Uc, First + 0x08, Last);
            WriteGuestListEntry(Uc, EntryHeadVa, EntryHeadVa, EntryHeadVa);
            DetachedHead = First;
        }
    }
    gKQueueCv.notify_all();
    return (PVOID)DetachedHead;
}

PVOID h_KeRemoveQueue(PVOID Queue, char WaitMode, PLARGE_INTEGER Timeout) {
    if (!Queue) return (PVOID)(uintptr_t)(uint32_t)STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentUc();
    if (!Uc) return (PVOID)(uintptr_t)(uint32_t)STATUS_INVALID_PARAMETER;

    const uint64_t QueueVa = (uint64_t)Queue;
    const uint64_t EntryHeadVa = QueueVa + offsetof(KevlarGuestKQueue, EntryListHead);
    auto* CurCtx = UnicornThread::GetCurrent();
    auto* Eth = UnicornThread::GetCurrentEthread();

    bool IsInfinite = (Timeout == nullptr);
    bool IsRelative = false;
    int64_t Remaining100Ns = 0;
    int64_t Deadline100Ns = 0;
    if (Timeout) {
        int64_t RawTimeout = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Timeout, &RawTimeout, sizeof(RawTimeout))) {
            return (PVOID)(uintptr_t)(uint32_t)STATUS_INVALID_PARAMETER;
        }
        if (RawTimeout == 0) {
            IsRelative = true;
            Remaining100Ns = 0;
        } else if (RawTimeout < 0) {
            IsRelative = true;
            uint64_t Pos = (RawTimeout == (std::numeric_limits<int64_t>::min)())
                ? (uint64_t)(std::numeric_limits<int64_t>::max)()
                : (uint64_t)(-(RawTimeout + 1)) + 1ULL;
            Remaining100Ns = (Pos > (uint64_t)(std::numeric_limits<int64_t>::max)())
                ? (std::numeric_limits<int64_t>::max)()
                : (int64_t)Pos;
        } else {
            Deadline100Ns = RawTimeout;
        }
    }

    // Track KTHREAD.Queue and CurrentCount across queue transitions.
    uint64_t OldQueueToNotify = 0;
    {
        std::lock_guard<std::mutex> Lk(gKQueueMu);
        if (Eth) {
            uint64_t PrevQueueVa = (uint64_t)Eth->Tcb.Queue;
            if (PrevQueueVa != 0) {
                uint32_t PrevCur = 0;
                if (UnicornMem::ReadGuestBytes(
                        Uc, PrevQueueVa + offsetof(KevlarGuestKQueue, CurrentCount), &PrevCur, sizeof(PrevCur)) &&
                    PrevCur > 0u) {
                    --PrevCur;
                    UnicornMem::WriteGuestBytes(
                        Uc, PrevQueueVa + offsetof(KevlarGuestKQueue, CurrentCount), &PrevCur, sizeof(PrevCur));
                }
                if (PrevQueueVa != QueueVa) {
                    OldQueueToNotify = PrevQueueVa;
                }
            }
            Eth->Tcb.Queue = (_DISPATCHER_HEADER*)QueueVa;
        }
    }
    if (OldQueueToNotify != 0) {
        gKQueueCv.notify_all();
    }

    auto TryDequeueLocked = [&](uint64_t& OutEntry, bool& OutRundown) -> bool {
        OutEntry = 0;
        OutRundown = false;
        KevlarGuestKQueue Q{};
        if (!UnicornMem::ReadGuestBytes(Uc, QueueVa, &Q, sizeof(Q))) {
            OutRundown = true;
            return false;
        }
        auto It = gKQueueStates.find(QueueVa);
        if ((It != gKQueueStates.end() && It->second.Rundown) || Q.Abandoned != 0u) {
            OutRundown = true;
            return false;
        }
        const uint32_t MaxCnt = (Q.MaximumCount == 0u) ? 1u : Q.MaximumCount;
        if (Q.CurrentCount < MaxCnt && !IsGuestListEmpty(Uc, EntryHeadVa)) {
            if (GuestRemoveHeadList(Uc, EntryHeadVa, OutEntry)) {
                int32_t NewSig = Q.SignalState - 1;
                uint32_t NewCur = Q.CurrentCount + 1u;
                UnicornMem::WriteGuestBytes(
                    Uc, QueueVa + offsetof(KevlarGuestKQueue, SignalState), &NewSig, sizeof(NewSig));
                UnicornMem::WriteGuestBytes(
                    Uc, QueueVa + offsetof(KevlarGuestKQueue, CurrentCount), &NewCur, sizeof(NewCur));
                return true;
            }
        }
        return false;
    };

    for (;;) {
        // Priority order: entry > rundown > APC > timeout.
        {
            std::lock_guard<std::mutex> Lk(gKQueueMu);
            uint64_t EntryVa = 0;
            bool IsRundown = false;
            if (TryDequeueLocked(EntryVa, IsRundown)) {
                return (PVOID)EntryVa;
            }
            if (IsRundown || ShouldAbortCurrentWait(CurCtx)) {
                return (PVOID)(uintptr_t)(uint32_t)STATUS_ABANDONED_WAIT_0;
            }
        }

        // Service APCs/alerts strictly OUTSIDE gKQueueMu.
        NTSTATUS BreakSt = STATUS_SUCCESS;
        if (KeServiceWaitApcsAndAlerts((uint8_t)WaitMode, FALSE, BreakSt)) {
            return (PVOID)(uintptr_t)(uint32_t)BreakSt;
        }

        if (!IsInfinite) {
            if (IsRelative && Remaining100Ns <= 0) {
                return (PVOID)(uintptr_t)(uint32_t)STATUS_TIMEOUT;
            }
            if (!IsRelative && GetVirtualSystemTime100Ns() >= Deadline100Ns) {
                return (PVOID)(uintptr_t)(uint32_t)STATUS_TIMEOUT;
            }
        }

        DWORD ChunkMs = 25u;
        if (!IsInfinite && IsRelative) {
            constexpr int64_t kMaxInt64 = (std::numeric_limits<int64_t>::max)();
            int64_t RemMs = (Remaining100Ns > kMaxInt64 - 9999LL)
                ? (kMaxInt64 / 10000LL)
                : ((Remaining100Ns + 9999LL) / 10000LL);
            if (RemMs < 1) RemMs = 1;
            if (RemMs < (int64_t)ChunkMs) ChunkMs = (DWORD)RemMs;
        }

        const bool WasPaused = GdbStub::IsPaused();
        const int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc{}, PostQpc{};
        QueryPerformanceCounter(&PreQpc);

        {
            std::unique_lock<std::mutex> Lk(gKQueueMu);
            uint64_t EntryVa = 0;
            bool IsRundown = false;
            if (TryDequeueLocked(EntryVa, IsRundown)) {
                return (PVOID)EntryVa;
            }
            if (IsRundown || ShouldAbortCurrentWait(CurCtx)) {
                return (PVOID)(uintptr_t)(uint32_t)STATUS_ABANDONED_WAIT_0;
            }
            gKQueueCv.wait_for(Lk, std::chrono::milliseconds(ChunkMs));
        }

        QueryPerformanceCounter(&PostQpc);
        const int64_t PostPause = GetTotalHostPauseQpcTicks();
        if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause &&
            UnicornEmu::QpcFrequency > 0 && PostQpc.QuadPart > PreQpc.QuadPart) {
            int64_t Elapsed100Ns = static_cast<int64_t>(
                (static_cast<double>(PostQpc.QuadPart - PreQpc.QuadPart) * 10000000.0) /
                static_cast<double>(UnicornEmu::QpcFrequency));
            if (Elapsed100Ns > 0) {
                AdvanceVirtualSleep100Ns(Elapsed100Ns);
                if (IsRelative) {
                    Remaining100Ns -= Elapsed100Ns;
                }
            }
        }
    }
}

} // namespace

void ExRundownQueue::RegisterExports() {
    // Standard rundown (8 + 7 Exf* aliases)
    Provider::AddFuncImpl("ExInitializeRundownProtection", h_ExInitializeRundownProtection);
    Provider::AddFuncImpl("ExReInitializeRundownProtection", h_ExReInitializeRundownProtection);
    Provider::AddFuncImpl("ExAcquireRundownProtection", h_ExAcquireRundownProtection);
    Provider::AddFuncImpl("ExAcquireRundownProtectionEx", h_ExAcquireRundownProtectionEx);
    Provider::AddFuncImpl("ExReleaseRundownProtection", h_ExReleaseRundownProtection);
    Provider::AddFuncImpl("ExReleaseRundownProtectionEx", h_ExReleaseRundownProtectionEx);
    Provider::AddFuncImpl("ExWaitForRundownProtectionRelease", h_ExWaitForRundownProtectionRelease);
    Provider::AddFuncImpl("ExRundownCompleted", h_ExRundownCompleted);

    Provider::AddFuncImpl("ExfAcquireRundownProtection", h_ExAcquireRundownProtection);
    Provider::AddFuncImpl("ExfAcquireRundownProtectionEx", h_ExAcquireRundownProtectionEx);
    Provider::AddFuncImpl("ExfReleaseRundownProtection", h_ExReleaseRundownProtection);
    Provider::AddFuncImpl("ExfReleaseRundownProtectionEx", h_ExReleaseRundownProtectionEx);
    Provider::AddFuncImpl("ExfWaitForRundownProtectionRelease", h_ExWaitForRundownProtectionRelease);
    Provider::AddFuncImpl("ExfRundownCompleted", h_ExRundownCompleted);
    Provider::AddFuncImpl("ExfReInitializeRundownProtection", h_ExReInitializeRundownProtection);

    // Cache-aware rundown (11)
    Provider::AddFuncImpl("ExSizeOfRundownProtectionCacheAware", h_ExSizeOfRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExAllocateCacheAwareRundownProtection", h_ExAllocateCacheAwareRundownProtection);
    Provider::AddFuncImpl("ExFreeCacheAwareRundownProtection", h_ExFreeCacheAwareRundownProtection);
    Provider::AddFuncImpl("ExInitializeRundownProtectionCacheAware", h_ExInitializeRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExReInitializeRundownProtectionCacheAware", h_ExReInitializeRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExAcquireRundownProtectionCacheAware", h_ExAcquireRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExAcquireRundownProtectionCacheAwareEx", h_ExAcquireRundownProtectionCacheAwareEx);
    Provider::AddFuncImpl("ExReleaseRundownProtectionCacheAware", h_ExReleaseRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExReleaseRundownProtectionCacheAwareEx", h_ExReleaseRundownProtectionCacheAwareEx);
    Provider::AddFuncImpl("ExWaitForRundownProtectionReleaseCacheAware", h_ExWaitForRundownProtectionReleaseCacheAware);
    Provider::AddFuncImpl("ExRundownCompletedCacheAware", h_ExRundownCompletedCacheAware);

    // _KQUEUE (6)
    Provider::AddFuncImpl("KeInitializeQueue", h_KeInitializeQueue);
    Provider::AddFuncImpl("KeInsertQueue", h_KeInsertQueue);
    Provider::AddFuncImpl("KeInsertHeadQueue", h_KeInsertHeadQueue);
    Provider::AddFuncImpl("KeRemoveQueue", h_KeRemoveQueue);
    Provider::AddFuncImpl("KeRundownQueue", h_KeRundownQueue);
    Provider::AddFuncImpl("KeReadStateQueue", h_KeReadStateQueue);
}

void ExRundownQueue::ResetAll() {
    gRundownCv.notify_all();
    {
        std::lock_guard<std::mutex> Lk(gKQueueMu);
        gKQueueStates.clear();
    }
    gKQueueCv.notify_all();
}
