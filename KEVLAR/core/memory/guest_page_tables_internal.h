#pragma once

#include "core/memory/guest_page_tables.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "api/nt/nt_memory.h"
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace GuestPageTables::detail {

struct PtFrameMeta {
    uint64_t PtPa = 0;
    uint64_t* HostEntries = nullptr;
    uint64_t ChunkVaBase = 0;
    uint64_t OwnerProcUc = 0;
    bool Populated = false;
};

struct ProcessHierarchy {
    uint64_t Cr3Phys = 0;
    uint64_t OwnerProcUc = 0;
    uint64_t* Pml4Host = nullptr;
    uint64_t LastEnsuredTopologyEpoch = 0;
    uint64_t LastEnsuredPhysLowEnd = 0;
    uint64_t LastEnsuredPhysHighEnd = 0;
    std::unordered_map<uint64_t, uint64_t> ChunkToPtPa; // (ChunkVaBase >> 21) -> PtPa
};

struct EnginePteOverride {
    bool Present = true;
    uint32_t Perms = UC_PROT_ALL;
    void* HostPage = nullptr;
    bool operator==(const EnginePteOverride& Rhs) const {
        return Present == Rhs.Present && Perms == Rhs.Perms && HostPage == Rhs.HostPage;
    }
};

struct Huge1GbOverride {
    bool Present = false;
    uint64_t HugeBasePa = 0; // 1 GB aligned PA (bits 51:30) when Present == true
    uint32_t Perms = UC_PROT_NONE;
};

enum class SelfRefSlotLevel : uint8_t {
    Pte   = 0,
    Pde   = 1,
    Pdpte = 2,
    Pml4e = 3
};

struct PendingPteWrite {
    uint64_t TargetVa = 0;
    uint64_t NewEntry = 0;
    SelfRefSlotLevel Level = SelfRefSlotLevel::Pte;
};

extern std::mutex gPtMutex;
extern std::unordered_map<uint64_t, uint64_t> gPidToCr3;
extern uint64_t gNextProcessCr3Pa;
extern std::unordered_map<uint32_t, uint64_t> gSharedKernelPdpts;
extern std::unordered_map<uint64_t, uint64_t> gSharedKernelChunkPts;
extern std::unordered_map<uint64_t, ProcessHierarchy> gHierarchies;
extern std::unordered_set<uint64_t> gDirectoryTablePages;
extern std::unordered_map<uint64_t, PtFrameMeta> gPtFrames;

struct PfnPageInfo {
    uint64_t PteAddress = 0; // Self-ref VA of PML4E/PDPTE/PDE/PTE mapping this PFN
    uint64_t PteFrame   = 0; // Parent page-table PFN containing PteAddress
    uint16_t UsedPtes   = 0; // Non-zero for PT/PD/PDPT/PML4 pages
};

extern std::unordered_map<uint64_t, PfnPageInfo> gPhysPfnInfo;
extern std::unordered_map<uint64_t, void*> gPfnDbPages; // PageOff -> 4 KB aligned host buffer
extern std::unordered_map<uint64_t, uint64_t> gPfnDbPageGen;
extern uint64_t gPfnDbGeneration;
extern uint64_t gPfnDbLastEnsuredPhysLowEnd;
extern uint64_t gPfnDbLastEnsuredPhysHighEnd;
extern uint64_t gPfnDbLastEnsuredInfoSize;
extern std::atomic<uint64_t> gMappingTopologyEpoch;

extern std::mutex gSelfRefMapLock;
extern std::unordered_map<uc_engine*, std::unordered_set<uint64_t>> gEngineSelfRefPages;
extern std::atomic<bool> gHasAnyCr3Overrides;
extern std::atomic<uint64_t> gCr3OverrideEpoch;
extern uint64_t gHugeDirOverrideEpoch;

// ScopeKey: 0ULL for shared kernel space (>= 0xFFFF800000000000), else Cr3Phys for user space.
extern std::unordered_map<uint64_t, std::map<uint64_t, EnginePteOverride>> gCr3PteOverrides;
extern std::unordered_map<uint64_t, std::unordered_set<uint64_t>> gCr3Blocked2MbChunks;
extern std::unordered_map<uint64_t, std::unordered_map<uint64_t, Huge1GbOverride>> gCr3Huge1GbOverrides;
extern std::unordered_map<uint64_t, std::unordered_set<uint64_t>> gCr3Blocked512GbSlots;

extern std::unordered_map<uc_engine*, std::map<uint64_t, EnginePteOverride>> gEngineAppliedOverrides;
extern std::unordered_map<uc_engine*, uint64_t> gEngineAppliedHugeDirEpoch;

extern std::atomic<bool> gHasPendingWriteThrough;
extern std::unordered_map<uc_engine*, std::vector<PendingPteWrite>> gPendingWriteThrough;

inline uint64_t GetOverrideScopeKey(uint64_t Cr3Phys, uint64_t Va) {
    return (Va >= 0xFFFF800000000000ULL) ? 0ULL : (Cr3Phys & kPtePfnMask);
}

inline bool IsProtectedEmulatorPage(uint64_t PageVa) {
    return !PageVa ||
           IsSelfRefVa(PageVa) ||
           IsPfnDatabaseVa(PageVa) ||
           PageVa == (EXCEPTION_TRAMPOLINE_UC & ~0xFFFULL) ||
           PageVa == CFG_STUB_PAGE_UC ||
           (PageVa >= SENTINEL_BASE_UC && PageVa < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE);
}

uint64_t BuildPteValueForPage(uint64_t PageVa, void* HostPagePtr, uint32_t UcPerms);
void EnsurePtFor2MbChunkLocked(ProcessHierarchy& H, uint64_t ChunkVaBase);
void RecordPhysPfnInfoLocked(uint64_t PhysPagePa, uint64_t PteAddress, uint64_t PteFrame, uint16_t UsedPtes, bool OverwriteIfLeaf = false);
void EnsurePfnDatabaseChunksLocked(ProcessHierarchy& H, uint64_t LowPhysEnd, uint64_t HighPhysEnd);
void PopulatePfnDatabasePtFrameLocked(PtFrameMeta& Frame, uint64_t Lo, uint64_t Hi);
void ResetPfnDatabaseLocked();

uint64_t ReadActiveCr3ForEngine(uc_engine* Uc, uint64_t& OutOwnerProcUc);
void PopulatePtFrameRangeLocked(PtFrameMeta& Frame, uint64_t SubStartVa, uint64_t SubEndVa);
bool UnmapNonProtectedSpanOnEngineLocked(uc_engine* Uc, uint64_t StartVa, uint64_t EndVa);
void DropCachedSelfRefPagesOnEngine(uc_engine* Uc);

void ApplyPteValueToEngine(uc_engine* Uc, uint64_t TargetPageVa, uint64_t NewPte);
void ApplyPdeValueToEngine(uc_engine* Uc, uint64_t TargetChunk2MbVa, uint64_t NewPde);
void ApplyPdpteValueToEngine(uc_engine* Uc, uint64_t TargetChunk1GbVa, uint64_t NewPdpte);
void ApplyPml4eValueToEngine(uc_engine* Uc, uint64_t TargetSlot512GbVa, uint64_t NewPml4e);

// Hierarchical override query (4KB PTE -> 2MB PDE -> 1GB PDPTE -> 512GB PML4E).
// Must be called with gSelfRefMapLock held.
bool ResolveHierarchicalOverrideLocked(
    uint64_t Cr3Phys,
    uint64_t PageVa,
    EnginePteOverride& OutOverride);

} // namespace GuestPageTables::detail
