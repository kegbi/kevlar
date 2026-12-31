#include "include/common.h"
#include "api/ps/ps_silo_prefix.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr uint32_t kMinSiloSlot = 1u;
constexpr uint32_t kMaxSiloSlot = 63u;
constexpr uint32_t kInvalidSiloSlot = 0xFFFFFFFFu;
constexpr uint32_t kMaxSiloContextBytes = 0x100000u;
constexpr NTSTATUS kStatusNotFound = (NTSTATUS)0xC0000225L;
constexpr NTSTATUS kStatusNameCollision = (NTSTATUS)0xC0000035L;
constexpr NTSTATUS kStatusInsufficientRes = (NTSTATUS)0xC000009AL;

struct GuestSiloMonitorRegistration {
    UCHAR Version;
    BOOLEAN MonitorHost;
    BOOLEAN MonitorExistingSilos;
    UCHAR Reserved[5];
    uint64_t DriverObjectName;
    uint64_t CreateCallback;
    uint64_t TerminateCallback;
};
static_assert(sizeof(GuestSiloMonitorRegistration) == 0x20, "SILO_MONITOR_REGISTRATION must be 0x20 bytes");

struct SiloMonitorState {
    uint64_t MonitorUc = 0;
    bool MonitorHost = false;
    bool MonitorExistingSilos = false;
    bool Started = false;
    bool Unregistering = false;
    uint64_t CreateCallbackUc = 0;
    uint64_t TerminateCallbackUc = 0;
    uint32_t ContextSlot = kInvalidSiloSlot;
};

struct SiloContextEntry {
    uint64_t BaseUc = 0;
    uint32_t Size = 0;
    uint64_t CleanupCallbackUc = 0;
    int32_t RefCount = 1;
    uint32_t AttachedSlot = kInvalidSiloSlot;
    bool Permanent = false;
};

struct PendingSiloCleanup {
    uint64_t BaseUc = 0;
    uint64_t CleanupCallbackUc = 0;
};

struct PrefixEntry {
    uint64_t EntryUc = 0;
    uint64_t PrefixUsUc = 0;
    std::wstring Text;
};

struct PrefixTableState {
    std::vector<PrefixEntry> Entries;
    size_t NextCursor = 0;
};

// Leaf mutexes: never invoke guest callbacks or allocate/free pool while held.
std::mutex gSiloMu;
std::array<bool, kMaxSiloSlot + 1> gSiloSlotUsed{};
std::array<uint64_t, kMaxSiloSlot + 1> gHostSiloSlots{};
std::unordered_map<uint64_t, SiloMonitorState> gSiloMonitors;
std::unordered_map<uint64_t, SiloContextEntry> gSiloContexts;

std::mutex gPrefixMu;
std::unordered_map<uint64_t, PrefixTableState> gPrefixTables;

thread_local uint64_t gCurrentThreadSilo = 0;

uc_engine* CurrentSiloUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedSiloPoolBase(uint64_t Va) {
    if (!Va) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(Va);
    return It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr;
}

void SafeFreeSiloPool(uc_engine* Uc, uint64_t Va) {
    if (Va && IsOwnedSiloPoolBase(Va)) {
        UnicornMem::FreePool(Uc ? Uc : CurrentSiloUc(), Va);
    }
}

uint32_t AllocSiloSlotLocked() {
    for (uint32_t S = kMinSiloSlot; S <= kMaxSiloSlot; ++S) {
        if (!gSiloSlotUsed[S]) {
            gSiloSlotUsed[S] = true;
            gHostSiloSlots[S] = 0;
            return S;
        }
    }
    return kInvalidSiloSlot;
}

void ReleaseSiloSlotLocked(uint32_t Slot, std::vector<PendingSiloCleanup>& OutCleanups) {
    if (Slot < kMinSiloSlot || Slot > kMaxSiloSlot) return;
    uint64_t CtxUc = gHostSiloSlots[Slot];
    gHostSiloSlots[Slot] = 0;
    gSiloSlotUsed[Slot] = false;
    if (CtxUc) {
        auto It = gSiloContexts.find(CtxUc);
        if (It != gSiloContexts.end()) {
            if (It->second.AttachedSlot == Slot) {
                It->second.AttachedSlot = kInvalidSiloSlot;
            }
            It->second.RefCount--;
            if (It->second.RefCount <= 0) {
                OutCleanups.push_back(PendingSiloCleanup{ It->second.BaseUc, It->second.CleanupCallbackUc });
                gSiloContexts.erase(It);
            }
        }
    }
    for (auto& [_, Mon] : gSiloMonitors) {
        if (Mon.ContextSlot == Slot) Mon.ContextSlot = kInvalidSiloSlot;
    }
}

void RunPendingCleanups(uc_engine* Uc, const std::vector<PendingSiloCleanup>& Cleanups) {
    for (const auto& Item : Cleanups) {
        if (Item.CleanupCallbackUc != 0) {
            uint64_t RetRax = 0;
            UnicornEmu::InvokeGuestFunction(Item.CleanupCallbackUc, Item.BaseUc, 0, 0, 0, 1, &RetRax, 0);
        }
        SafeFreeSiloPool(Uc, Item.BaseUc);
    }
}

// ---------- Silo Monitor & Silo Contexts ----------

NTSTATUS h_PsRegisterSiloMonitor(PVOID Registration, PVOID* ReturnedMonitor) {
    if (!Registration || !ReturnedMonitor) return STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentSiloUc();
    if (!Uc) return kStatusInsufficientRes;

    GuestSiloMonitorRegistration Reg{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Registration, &Reg, sizeof(Reg))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Reg.Version == 0) return STATUS_INVALID_PARAMETER;

    uint64_t MonUc = UnicornMem::AllocatePoolWithTag(Uc, 0x20u, 'noMS');
    if (!MonUc) return kStatusInsufficientRes;

    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        SiloMonitorState State{};
        State.MonitorUc = MonUc;
        State.MonitorHost = (Reg.MonitorHost != 0);
        State.MonitorExistingSilos = (Reg.MonitorExistingSilos != 0);
        State.CreateCallbackUc = Reg.CreateCallback;
        State.TerminateCallbackUc = Reg.TerminateCallback;
        State.ContextSlot = AllocSiloSlotLocked();
        gSiloMonitors[MonUc] = State;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnedMonitor, &MonUc, sizeof(MonUc))) {
        std::vector<PendingSiloCleanup> Cleanups;
        {
            std::lock_guard<std::mutex> Guard(gSiloMu);
            auto It = gSiloMonitors.find(MonUc);
            if (It != gSiloMonitors.end()) {
                if (It->second.ContextSlot != kInvalidSiloSlot) {
                    ReleaseSiloSlotLocked(It->second.ContextSlot, Cleanups);
                }
                gSiloMonitors.erase(It);
            }
        }
        RunPendingCleanups(Uc, Cleanups);
        SafeFreeSiloPool(Uc, MonUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_PsStartSiloMonitor(PVOID Monitor) {
    if (!Monitor) return STATUS_INVALID_PARAMETER;
    uint64_t MonUc = (uint64_t)Monitor;
    uint64_t CreateCb = 0;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        auto It = gSiloMonitors.find(MonUc);
        if (It == gSiloMonitors.end() || It->second.Started || It->second.Unregistering) {
            return STATUS_INVALID_PARAMETER;
        }
        It->second.Started = true;
        if (It->second.MonitorHost && It->second.CreateCallbackUc != 0) {
            CreateCb = It->second.CreateCallbackUc;
        }
    }

    if (CreateCb != 0) {
        uint64_t RetRax = 0;
        bool Ok = UnicornEmu::InvokeGuestFunction(CreateCb, 0 /*Host silo = nullptr*/, 0, 0, 0, 1, &RetRax, 0);
        NTSTATUS St = Ok ? (NTSTATUS)(uint32_t)RetRax : (NTSTATUS)0xC0000001L;
        if (St < 0) {
            std::lock_guard<std::mutex> Guard(gSiloMu);
            auto It = gSiloMonitors.find(MonUc);
            if (It != gSiloMonitors.end()) It->second.Started = false;
            return St;
        }
    }
    return STATUS_SUCCESS;
}

void h_PsUnregisterSiloMonitor(PVOID Monitor) {
    if (!Monitor) return;
    uint64_t MonUc = (uint64_t)Monitor;
    uint64_t TermCb = 0;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        auto It = gSiloMonitors.find(MonUc);
        if (It != gSiloMonitors.end() && !It->second.Unregistering) {
            Found = true;
            It->second.Unregistering = true;
            const bool WasStarted = It->second.Started;
            It->second.Started = false;
            if (WasStarted && It->second.MonitorHost && It->second.TerminateCallbackUc != 0) {
                TermCb = It->second.TerminateCallbackUc;
            }
        }
    }
    if (!Found) return;

    if (TermCb != 0) {
        uint64_t RetRax = 0;
        UnicornEmu::InvokeGuestFunction(TermCb, 0 /*Host silo = nullptr*/, 0, 0, 0, 1, &RetRax, 0);
    }

    std::vector<PendingSiloCleanup> Cleanups;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        auto It = gSiloMonitors.find(MonUc);
        if (It != gSiloMonitors.end()) {
            uint32_t Slot = It->second.ContextSlot;
            gSiloMonitors.erase(It);
            if (Slot != kInvalidSiloSlot) {
                ReleaseSiloSlotLocked(Slot, Cleanups);
            }
        }
    }
    auto* Uc = CurrentSiloUc();
    RunPendingCleanups(Uc, Cleanups);
    SafeFreeSiloPool(Uc, MonUc);
}

ULONG h_PsGetSiloMonitorContextSlot(PVOID Monitor) {
    if (!Monitor) return kInvalidSiloSlot;
    std::lock_guard<std::mutex> Guard(gSiloMu);
    auto It = gSiloMonitors.find((uint64_t)Monitor);
    if (It == gSiloMonitors.end()) return kInvalidSiloSlot;
    if (It->second.ContextSlot == kInvalidSiloSlot) {
        It->second.ContextSlot = AllocSiloSlotLocked();
    }
    return It->second.ContextSlot;
}

NTSTATUS h_PsAllocSiloContextSlot(ULONG_PTR Reserved, PULONG ContextSlot) {
    (void)Reserved;
    if (!ContextSlot) return STATUS_INVALID_PARAMETER;
    uint32_t Slot = kInvalidSiloSlot;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        Slot = AllocSiloSlotLocked();
    }
    if (Slot == kInvalidSiloSlot) return kStatusInsufficientRes;
    if (!UnicornMem::WriteGuestBytes(CurrentSiloUc(), (uint64_t)ContextSlot, &Slot, sizeof(Slot))) {
        std::vector<PendingSiloCleanup> Cleanups;
        {
            std::lock_guard<std::mutex> Guard(gSiloMu);
            ReleaseSiloSlotLocked(Slot, Cleanups);
        }
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_PsFreeSiloContextSlot(ULONG ContextSlot) {
    if (ContextSlot < kMinSiloSlot || ContextSlot > kMaxSiloSlot) {
        return STATUS_INVALID_PARAMETER;
    }
    std::vector<PendingSiloCleanup> Cleanups;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        if (!gSiloSlotUsed[ContextSlot]) return STATUS_INVALID_PARAMETER;
        ReleaseSiloSlotLocked(ContextSlot, Cleanups);
    }
    RunPendingCleanups(CurrentSiloUc(), Cleanups);
    return STATUS_SUCCESS;
}

NTSTATUS h_PsCreateSiloContext(PVOID Silo, ULONG Size, ULONG PoolType, PVOID CleanupCallback, PVOID* ReturnedSiloContext) {
    (void)PoolType;
    if (Silo != nullptr || !ReturnedSiloContext || Size == 0 || Size > kMaxSiloContextBytes) {
        return STATUS_INVALID_PARAMETER;
    }
    auto* Uc = CurrentSiloUc();
    if (!Uc) return kStatusInsufficientRes;

    uint64_t CtxUc = UnicornMem::AllocatePoolWithTag(Uc, Size, 'xClS');
    if (!CtxUc) return kStatusInsufficientRes;
    std::vector<uint8_t> Zeros(Size, 0);
    if (!UnicornMem::WriteGuestBytes(Uc, CtxUc, Zeros.data(), Zeros.size())) {
        SafeFreeSiloPool(Uc, CtxUc);
        return STATUS_INVALID_PARAMETER;
    }

    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        SiloContextEntry Entry{};
        Entry.BaseUc = CtxUc;
        Entry.Size = Size;
        Entry.CleanupCallbackUc = (uint64_t)CleanupCallback;
        Entry.RefCount = 1;
        gSiloContexts[CtxUc] = Entry;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnedSiloContext, &CtxUc, sizeof(CtxUc))) {
        {
            std::lock_guard<std::mutex> Guard(gSiloMu);
            gSiloContexts.erase(CtxUc);
        }
        SafeFreeSiloPool(Uc, CtxUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS InsertSiloContextCommon(PVOID Silo, ULONG ContextSlot, PVOID SiloContext, bool Permanent) {
    if (Silo != nullptr || !SiloContext || ContextSlot < kMinSiloSlot || ContextSlot > kMaxSiloSlot) {
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t CtxUc = (uint64_t)SiloContext;
    std::lock_guard<std::mutex> Guard(gSiloMu);
    if (!gSiloSlotUsed[ContextSlot]) return STATUS_INVALID_PARAMETER;
    auto It = gSiloContexts.find(CtxUc);
    if (It == gSiloContexts.end()) return STATUS_INVALID_PARAMETER;
    if (gHostSiloSlots[ContextSlot] != 0) return kStatusNameCollision;
    gHostSiloSlots[ContextSlot] = CtxUc;
    It->second.AttachedSlot = ContextSlot;
    It->second.Permanent = Permanent;
    It->second.RefCount++;
    return STATUS_SUCCESS;
}

NTSTATUS h_PsInsertSiloContext(PVOID Silo, ULONG ContextSlot, PVOID SiloContext) {
    return InsertSiloContextCommon(Silo, ContextSlot, SiloContext, false);
}

NTSTATUS h_PsInsertPermanentSiloContext(PVOID Silo, ULONG ContextSlot, PVOID SiloContext) {
    return InsertSiloContextCommon(Silo, ContextSlot, SiloContext, true);
}

static NTSTATUS GetSiloContextCommon(PVOID Silo, ULONG ContextSlot, PVOID* ReturnedSiloContext, bool AddRef) {
    if (Silo != nullptr || !ReturnedSiloContext || ContextSlot < kMinSiloSlot || ContextSlot > kMaxSiloSlot) {
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t OutVa = 0;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        if (!gSiloSlotUsed[ContextSlot]) return STATUS_INVALID_PARAMETER;
        OutVa = gHostSiloSlots[ContextSlot];
        if (OutVa != 0) {
            auto It = gSiloContexts.find(OutVa);
            if (It != gSiloContexts.end()) {
                if (AddRef) It->second.RefCount++;
                Found = true;
            }
        }
    }
    if (!UnicornMem::WriteGuestBytes(CurrentSiloUc(), (uint64_t)ReturnedSiloContext, &OutVa, sizeof(OutVa))) {
        if (Found && AddRef) {
            std::lock_guard<std::mutex> Guard(gSiloMu);
            auto It = gSiloContexts.find(OutVa);
            if (It != gSiloContexts.end()) It->second.RefCount--;
        }
        return STATUS_INVALID_PARAMETER;
    }
    return Found ? STATUS_SUCCESS : kStatusNotFound;
}

NTSTATUS h_PsGetSiloContext(PVOID Silo, ULONG ContextSlot, PVOID* ReturnedSiloContext) {
    return GetSiloContextCommon(Silo, ContextSlot, ReturnedSiloContext, true);
}

NTSTATUS h_PsGetPermanentSiloContext(PVOID Silo, ULONG ContextSlot, PVOID* ReturnedSiloContext) {
    return GetSiloContextCommon(Silo, ContextSlot, ReturnedSiloContext, false);
}

void h_PsReferenceSiloContext(PVOID SiloContext) {
    if (!SiloContext) return;
    std::lock_guard<std::mutex> Guard(gSiloMu);
    auto It = gSiloContexts.find((uint64_t)SiloContext);
    if (It != gSiloContexts.end()) {
        It->second.RefCount++;
    }
}

void h_PsDereferenceSiloContext(PVOID SiloContext) {
    if (!SiloContext) return;
    uint64_t CtxUc = (uint64_t)SiloContext;
    std::vector<PendingSiloCleanup> Cleanups;
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        auto It = gSiloContexts.find(CtxUc);
        if (It == gSiloContexts.end()) return;
        It->second.RefCount--;
        if (It->second.RefCount <= 0) {
            if (It->second.AttachedSlot >= kMinSiloSlot && It->second.AttachedSlot <= kMaxSiloSlot &&
                gHostSiloSlots[It->second.AttachedSlot] == CtxUc) {
                gHostSiloSlots[It->second.AttachedSlot] = 0;
            }
            Cleanups.push_back(PendingSiloCleanup{ It->second.BaseUc, It->second.CleanupCallbackUc });
            gSiloContexts.erase(It);
        }
    }
    if (!Cleanups.empty()) {
        RunPendingCleanups(CurrentSiloUc(), Cleanups);
    }
}

PVOID h_PsGetHostSilo() { return nullptr; }
PVOID h_PsGetCurrentSilo() { return (PVOID)gCurrentThreadSilo; }
PVOID h_PsGetCurrentServerSilo() { return nullptr; }
PVOID h_PsGetParentSilo(PVOID Silo) { (void)Silo; return nullptr; }

NTSTATUS h_PsGetJobSilo(PVOID Job, PVOID* Silo) {
    (void)Job;
    if (!Silo) return STATUS_INVALID_PARAMETER;
    uint64_t Zero = 0;
    return UnicornMem::WriteGuestBytes(CurrentSiloUc(), (uint64_t)Silo, &Zero, sizeof(Zero))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

BOOLEAN h_PsIsHostSilo(PVOID Silo) { return (Silo == nullptr) ? TRUE : FALSE; }
BOOLEAN h_PsIsCurrentThreadInServerSilo() { return FALSE; }
ULONG h_PsGetSiloIdentifier(PVOID Silo) { (void)Silo; return 0u; }
PVOID h_IoGetSilo(PVOID FileObject) { (void)FileObject; return nullptr; }

PVOID h_PsAttachSiloToCurrentThread(PVOID Silo) {
    uint64_t Prev = gCurrentThreadSilo;
    gCurrentThreadSilo = (uint64_t)Silo;
    return (PVOID)Prev;
}

void h_PsDetachSiloFromCurrentThread(PVOID PreviousSilo) {
    gCurrentThreadSilo = (uint64_t)PreviousSilo;
}

// ---------- Unicode Prefix Table ----------

bool WideEq(wchar_t A, wchar_t B, bool CaseInsensitive) {
    return CaseInsensitive ? (std::towlower(A) == std::towlower(B)) : (A == B);
}

bool IsComponentPrefixMatch(const std::wstring& Prefix, const std::wstring& FullName, bool CaseInsensitive, bool& OutExactCase) {
    OutExactCase = false;
    if (Prefix.size() > FullName.size()) return false;
    bool ExactCase = true;
    for (size_t I = 0; I < Prefix.size(); ++I) {
        if (Prefix[I] != FullName[I]) {
            ExactCase = false;
            if (!WideEq(Prefix[I], FullName[I], CaseInsensitive)) return false;
        }
    }
    if (Prefix.size() < FullName.size() && !Prefix.empty() && Prefix.back() != L'\\' && FullName[Prefix.size()] != L'\\') {
        return false;
    }
    OutExactCase = ExactCase;
    return true;
}

void h_RtlInitializeUnicodePrefix(PVOID PrefixTable) {
    if (!PrefixTable) return;
    uint8_t Header[0x18] = {};
    WriteLe<uint16_t>(Header + 0, static_cast<uint16_t>(0x0201u)); // RTL_NTC_UNICODE_PREFIX_TABLE
    if (!UnicornMem::WriteGuestBytes(CurrentSiloUc(), (uint64_t)PrefixTable, Header, sizeof(Header))) {
        return;
    }
    std::lock_guard<std::mutex> Guard(gPrefixMu);
    gPrefixTables[(uint64_t)PrefixTable] = PrefixTableState{};
}

BOOLEAN h_RtlInsertUnicodePrefix(PVOID PrefixTable, PUNICODE_STRING Prefix, PVOID PrefixTableEntry) {
    if (!PrefixTable || !Prefix || !PrefixTableEntry) return FALSE;
    auto* Uc = CurrentSiloUc();
    std::wstring Text;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)Prefix, Text, 32767)) {
        return FALSE;
    }
    uint64_t TableUc = (uint64_t)PrefixTable;
    uint64_t EntryUc = (uint64_t)PrefixTableEntry;
    {
        std::lock_guard<std::mutex> Guard(gPrefixMu);
        auto& Table = gPrefixTables[TableUc];
        for (const auto& E : Table.Entries) {
            if (E.Text == Text) return FALSE;
        }
        Table.Entries.push_back(PrefixEntry{ EntryUc, (uint64_t)Prefix, Text });
    }
    uint8_t EntryHdr[0x38] = {};
    WriteLe<uint16_t>(EntryHdr + 0x00, static_cast<uint16_t>(0x0202u)); // RTL_NTC_UNICODE_PREFIX_TABLE_ENTRY
    WriteLe<uint16_t>(EntryHdr + 0x02, static_cast<uint16_t>((uint16_t)(Text.size() * sizeof(wchar_t))));
    WriteLe<uint64_t>(EntryHdr + 0x30, static_cast<uint64_t>((uint64_t)Prefix));
    UnicornMem::WriteGuestBytes(Uc, EntryUc, EntryHdr, sizeof(EntryHdr));
    return TRUE;
}

PVOID h_RtlFindUnicodePrefix(PVOID PrefixTable, PUNICODE_STRING FullName, BOOLEAN CaseInsensitiveIndex) {
    if (!PrefixTable || !FullName) return nullptr;
    auto* Uc = CurrentSiloUc();
    std::wstring Name;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)FullName, Name, 32767)) {
        return nullptr;
    }
    const bool CI = (CaseInsensitiveIndex != 0);
    uint64_t BestEntry = 0;
    size_t BestLen = 0;
    bool BestExact = false;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gPrefixMu);
        auto It = gPrefixTables.find((uint64_t)PrefixTable);
        if (It == gPrefixTables.end()) return nullptr;
        for (size_t I = 0; I < It->second.Entries.size(); ++I) {
            const auto& E = It->second.Entries[I];
            bool Exact = false;
            if (IsComponentPrefixMatch(E.Text, Name, CI, Exact)) {
                if (!Found || E.Text.size() > BestLen || (E.Text.size() == BestLen && Exact && !BestExact)) {
                    Found = true;
                    BestLen = E.Text.size();
                    BestExact = Exact;
                    BestEntry = E.EntryUc;
                    It->second.NextCursor = I + 1;
                }
            }
        }
    }
    return (PVOID)BestEntry;
}

void h_RtlRemoveUnicodePrefix(PVOID PrefixTable, PVOID PrefixTableEntry) {
    if (!PrefixTable || !PrefixTableEntry) return;
    uint64_t EntryUc = (uint64_t)PrefixTableEntry;
    std::lock_guard<std::mutex> Guard(gPrefixMu);
    auto It = gPrefixTables.find((uint64_t)PrefixTable);
    if (It == gPrefixTables.end()) return;
    auto& Vec = It->second.Entries;
    for (size_t I = 0; I < Vec.size(); ++I) {
        if (Vec[I].EntryUc == EntryUc) {
            Vec.erase(Vec.begin() + (ptrdiff_t)I);
            if (It->second.NextCursor > I) It->second.NextCursor--;
            if (It->second.NextCursor > Vec.size()) It->second.NextCursor = Vec.size();
            break;
        }
    }
}

PVOID h_RtlNextUnicodePrefix(PVOID PrefixTable, BOOLEAN Restart) {
    if (!PrefixTable) return nullptr;
    std::lock_guard<std::mutex> Guard(gPrefixMu);
    auto It = gPrefixTables.find((uint64_t)PrefixTable);
    if (It == gPrefixTables.end()) return nullptr;
    if (Restart) It->second.NextCursor = 0;
    if (It->second.NextCursor >= It->second.Entries.size()) return nullptr;
    return (PVOID)It->second.Entries[It->second.NextCursor++].EntryUc;
}

} // namespace

namespace PsSiloPrefix {

void RegisterExports() {
    Provider::AddFuncImpl("PsRegisterSiloMonitor", h_PsRegisterSiloMonitor);
    Provider::AddFuncImpl("PsStartSiloMonitor", h_PsStartSiloMonitor);
    Provider::AddFuncImpl("PsUnregisterSiloMonitor", h_PsUnregisterSiloMonitor);
    Provider::AddFuncImpl("PsGetSiloMonitorContextSlot", h_PsGetSiloMonitorContextSlot);
    Provider::AddFuncImpl("PsAllocSiloContextSlot", h_PsAllocSiloContextSlot);
    Provider::AddFuncImpl("PsFreeSiloContextSlot", h_PsFreeSiloContextSlot);
    Provider::AddFuncImpl("PsCreateSiloContext", h_PsCreateSiloContext);
    Provider::AddFuncImpl("PsInsertSiloContext", h_PsInsertSiloContext);
    Provider::AddFuncImpl("PsInsertPermanentSiloContext", h_PsInsertPermanentSiloContext);
    Provider::AddFuncImpl("PsGetSiloContext", h_PsGetSiloContext);
    Provider::AddFuncImpl("PsGetPermanentSiloContext", h_PsGetPermanentSiloContext);
    Provider::AddFuncImpl("PsReferenceSiloContext", h_PsReferenceSiloContext);
    Provider::AddFuncImpl("PsDereferenceSiloContext", h_PsDereferenceSiloContext);
    Provider::AddFuncImpl("PsGetHostSilo", h_PsGetHostSilo);
    Provider::AddFuncImpl("PsGetCurrentSilo", h_PsGetCurrentSilo);
    Provider::AddFuncImpl("PsGetCurrentServerSilo", h_PsGetCurrentServerSilo);
    Provider::AddFuncImpl("PsGetParentSilo", h_PsGetParentSilo);
    Provider::AddFuncImpl("PsGetJobSilo", h_PsGetJobSilo);
    Provider::AddFuncImpl("PsIsHostSilo", h_PsIsHostSilo);
    Provider::AddFuncImpl("PsIsCurrentThreadInServerSilo", h_PsIsCurrentThreadInServerSilo);
    Provider::AddFuncImpl("PsGetSiloIdentifier", h_PsGetSiloIdentifier);
    Provider::AddFuncImpl("IoGetSilo", h_IoGetSilo);
    Provider::AddFuncImpl("PsAttachSiloToCurrentThread", h_PsAttachSiloToCurrentThread);
    Provider::AddFuncImpl("PsDetachSiloFromCurrentThread", h_PsDetachSiloFromCurrentThread);

    Provider::AddFuncImpl("RtlInitializeUnicodePrefix", h_RtlInitializeUnicodePrefix);
    Provider::AddFuncImpl("RtlInsertUnicodePrefix", h_RtlInsertUnicodePrefix);
    Provider::AddFuncImpl("RtlFindUnicodePrefix", h_RtlFindUnicodePrefix);
    Provider::AddFuncImpl("RtlRemoveUnicodePrefix", h_RtlRemoveUnicodePrefix);
    Provider::AddFuncImpl("RtlNextUnicodePrefix", h_RtlNextUnicodePrefix);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gSiloMu);
        gSiloSlotUsed.fill(false);
        gHostSiloSlots.fill(0);
        gSiloMonitors.clear();
        gSiloContexts.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gPrefixMu);
        gPrefixTables.clear();
    }
    gCurrentThreadSilo = 0;
}

} // namespace PsSiloPrefix
