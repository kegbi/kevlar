#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>

namespace GuestPageTables {

constexpr uint64_t kSelfRefPml4Index   = 0x1EDULL;
constexpr uint64_t kSelfRefWindowStart = 0xFFFFF68000000000ULL;
constexpr uint64_t kSelfRefWindowEnd   = 0xFFFFF6FFFFFFFFFFULL;
constexpr uint64_t kPteBaseVa          = 0xFFFFF68000000000ULL;
constexpr uint64_t kPdeBaseVa          = 0xFFFFF6FB40000000ULL;
constexpr uint64_t kPpeBaseVa          = 0xFFFFF6FB7DA00000ULL;
constexpr uint64_t kPxeBaseVa          = 0xFFFFF6FB7DBED000ULL;
constexpr uint64_t kPxeSelfMapVa       = 0xFFFFF6FB7DBEDF68ULL;
constexpr uint64_t kPtePfnMask         = 0x0000FFFFFFFFF000ULL;
constexpr uint64_t kLargePdePsBit      = 0x0000000000000080ULL;
constexpr uint64_t kLargePdeRsvdMask   = 0x00000000001FE000ULL;
constexpr uint64_t kLargePdePfnMask    = 0x0000FFFFFFE00000ULL;
constexpr uint64_t kHugePdptePsBit     = 0x0000000000000080ULL;
constexpr uint64_t kHugePdpteRsvdMask  = 0x000000003FFFE000ULL;
constexpr uint64_t kHugePdptePfnMask   = 0x0000FFFFC0000000ULL;
constexpr uint64_t kPml4eRsvdPsBit     = 0x0000000000000080ULL;
constexpr uint64_t kPfnDatabasePml4Index = 0x1F5ULL;
constexpr uint64_t kPfnDatabaseBaseVa    = 0xFFFFFA8000000000ULL;
constexpr uint64_t kPfnDatabaseSpanBytes = 0x0000000010000000ULL; // 256 MiB (PFNs up to ~21 GiB)
constexpr uint64_t kPfnDatabaseEndVa     = kPfnDatabaseBaseVa + kPfnDatabaseSpanBytes - 1ULL;
constexpr uint64_t kMmPfnEntrySize       = 0x30ULL; // Win10/11 x64 sizeof(_MMPFN)

inline bool IsSelfRefVa(uint64_t Va) {
    return Va >= kSelfRefWindowStart && Va <= kSelfRefWindowEnd;
}

inline bool IsPfnDatabaseVa(uint64_t Va) {
    return Va >= kPfnDatabaseBaseVa && Va <= kPfnDatabaseEndVa;
}

// Deterministic physical DirectoryTableBase (CR3) allocator for synthetic EPROCESS instances.
uint64_t AllocateDirectoryTableBaseForPid(uint64_t Pid);

// Ensure PML4/PDPT/PD hierarchy (and PT frames) exist in physical memory for (Cr3, OwnerProcUc).
void EnsureHierarchyForProcess(uint64_t Cr3, uint64_t OwnerProcUc);

// Refresh any page-table physical frames overlapping [PhysAddr, PhysAddr + SpanBytes) before a guest physical read/map.
void SyncForPhysicalSpan(uint64_t PhysAddr, uint64_t SpanBytes);

// Refresh any materialized PT entries overlapping [StartVa, EndVa) after protection/unmap changes.
void NotifyVaRangeChanged(uint64_t StartVa, uint64_t EndVa);

// Resolve a VA inside [0xFFFFF68000000000, 0xFFFFF6FFFFFFFFFF] for Uc's active CR3.
// Returns nullptr if any intermediate PML4E/PDPTE/PDE has Present == 0.
void* ResolveSelfRefVa(uc_engine* Uc, uint64_t SelfVa);

// Lazily map a 4 KB self-referential page-table page onto Uc if valid for Uc's active CR3.
bool TryMapSelfRefPageOnEngine(uc_engine* Uc, uint64_t SelfVa);

// Resolve or lazily map a 4 KB synthesized _MMPFN page inside [kPfnDatabaseBaseVa, kPfnDatabaseEndVa].
void* ResolvePfnDatabaseVa(uc_engine* Uc, uint64_t PfnVa);
bool TryMapPfnDatabasePageOnEngine(uc_engine* Uc, uint64_t PfnVa);

// Queue a raw guest store into [kSelfRefWindowStart, kSelfRefWindowEnd] from UC_HOOK_MEM_WRITE
// without mutating QEMU's soft-TLB mid-store, then drain at the next safe code/block boundary.
void ApplySelfRefWriteThrough(uc_engine* Uc, uint64_t SelfVa, int Size, uint64_t Value);
void ApplySelfRefWriteThroughBuffer(uc_engine* Uc, uint64_t SelfVa, const void* Data, size_t Size);
bool FlushPendingWriteThrough(uc_engine* Uc);

// Synchronize Uc's FlatView mapping for TargetVa from Uc's active CR3 4-level page tables (INVLPG / INVPCID).
void SyncEnginePageFromGuestPte(uc_engine* Uc, uint64_t TargetVa);

// Returns true if guest explicitly cleared Present=0 (or set invalid reserved bits) on PageVa's PTE/PDE/PDPTE/PML4E.
bool IsEnginePageBlockedByGuestPte(uc_engine* Uc, uint64_t PageVa);

// Resolve an active guest PTE / 2 MB PDE / 1 GB PDPTE override host pointer for GuestVa on Uc.
// Sets OutBlocked = true and returns nullptr if Present=0 (or reserved bits invalid) was explicitly written.
void* ResolveEnginePteOverrideHostPtr(uc_engine* Uc, uint64_t GuestVa, bool& OutBlocked, uint32_t* OutPerms = nullptr);

// Monotonic epoch incremented whenever any CR3 / shared-kernel PTE, PDE, PDPTE, or PML4E override changes.
uint64_t GetCr3OverrideEpoch();
bool HasAnyCr3Overrides();

// Force a global TLB synchronization epoch bump across all active worker engines (e.g. after KeIpiGenericCall / INVPCID).
void RequestGlobalTlbShootdown();

// Materialize active CR3 + shared-kernel overrides onto Uc's FlatView.
void ApplyCr3OverridesToEngine(uc_engine* Uc);

// Incrementally synchronize Uc's FlatView on Uc's own execution thread when GetCr3OverrideEpoch() advances.
// Returns true if any mapping on Uc changed (requiring soft-TLB flush via uc_emu_stop + resume).
bool SyncEngineCr3Overrides(uc_engine* Uc, uint64_t& InOutSeenEpoch);

// Lazily map a single 4 KB page from active CR3 + shared-kernel PTE / 2 MB PDE / 1 GB PDPTE overrides onto Uc.
bool TryMapCr3OverridePageOnEngine(uc_engine* Uc, uint64_t PageVa, uint32_t& OutPerms);

// Unmap cached self-referential PTE pages on Uc when CR3 changes or Uc closes.
void InvalidateEngineSelfRefMappings(uc_engine* Uc, bool DoUnmap);

void ResetAll();

} // namespace GuestPageTables
