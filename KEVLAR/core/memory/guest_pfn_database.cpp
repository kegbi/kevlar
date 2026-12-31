#include "core/memory/guest_page_tables_internal.h"
#include <algorithm>
#include <cstring>
#include <malloc.h>
#include <set>

namespace GuestPageTables {

namespace detail {

std::unordered_map<uint64_t, PfnPageInfo> gPhysPfnInfo;
std::unordered_map<uint64_t, void*> gPfnDbPages;
std::unordered_map<uint64_t, uint64_t> gPfnDbPageGen;
uint64_t gPfnDbGeneration = 1;
uint64_t gPfnDbLastEnsuredPhysLowEnd = 0;
uint64_t gPfnDbLastEnsuredPhysHighEnd = 0;
uint64_t gPfnDbLastEnsuredInfoSize = 0;

namespace {

bool BuildMmPfnEntryLocked(uint64_t Pfn, uint8_t OutEntry[kMmPfnEntrySize]) {
    const uint64_t Pa = Pfn << 12;
    PfnPageInfo Info{};
    auto It = gPhysPfnInfo.find(Pa);
    if (It != gPhysPfnInfo.end()) {
        Info = It->second;
    } else {
        void* HostPtr = ProcessVmManager::LookupRegisteredPhysPageHostNoSync(Pa);
        if (!HostPtr)
            return false;
        const uint64_t GuestVa = ProcessVmManager::ResolveHostPtrToGuestVa(HostPtr, false);
        if (GuestVa) {
            Info.PteAddress = kPteBaseVa + (((GuestVa & 0xFFFFFFFFFFFFULL) >> 12) << 3);
            if (GuestVa >= 0xFFFF800000000000ULL) {
                auto PtIt = gSharedKernelChunkPts.find((GuestVa & ~0x1FFFFFULL) >> 21);
                if (PtIt != gSharedKernelChunkPts.end()) {
                    Info.PteFrame = PtIt->second >> 12;
                }
            }
        }
    }

    memset(OutEntry, 0, kMmPfnEntrySize);
    const uint64_t ShareCount = 1ULL;
    const uint16_t RefCount = 1u;
    const uint8_t FlagsE3 = 0x46u;   // PageLocation = ActiveAndValid (6), CacheAttribute = MiCached (1)
    const uint8_t Priority = 0x05u;
    const uint64_t PteFrame40 = Info.PteFrame & 0xFFFFFFFFFFULL;

    memcpy(OutEntry + 0x08, &Info.PteAddress, sizeof(Info.PteAddress));
    const uint64_t OrigPte = 0x80ULL;
    memcpy(OutEntry + 0x10, &OrigPte, sizeof(OrigPte));
    memcpy(OutEntry + 0x18, &ShareCount, sizeof(ShareCount));
    memcpy(OutEntry + 0x20, &RefCount, sizeof(RefCount));
    OutEntry[0x22] = FlagsE3;
    OutEntry[0x23] = Priority;
    memcpy(OutEntry + 0x24, &Info.UsedPtes, sizeof(Info.UsedPtes));
    memcpy(OutEntry + 0x28, &PteFrame40, sizeof(PteFrame40));
    return true;
}

bool FillPfnDbHostPageLocked(uint64_t PageOff, uint8_t* PageHost) {
    memset(PageHost, 0, 0x1000);
    const uint64_t FirstPfn = PageOff / kMmPfnEntrySize;
    const uint64_t LastPfn = (PageOff + 0xFFFULL) / kMmPfnEntrySize;
    bool Any = false;
    uint8_t Entry[kMmPfnEntrySize];
    for (uint64_t Pfn = FirstPfn; Pfn <= LastPfn; ++Pfn) {
        if (!BuildMmPfnEntryLocked(Pfn, Entry))
            continue;
        Any = true;
        const uint64_t EntryStart = Pfn * kMmPfnEntrySize;
        const uint64_t EntryEnd = EntryStart + kMmPfnEntrySize;
        const uint64_t CopyLo = (std::max)(EntryStart, PageOff);
        const uint64_t CopyHi = (std::min)(EntryEnd, PageOff + 0x1000ULL);
        if (CopyHi > CopyLo) {
            memcpy(PageHost + (CopyLo - PageOff), Entry + (CopyLo - EntryStart), (size_t)(CopyHi - CopyLo));
        }
    }
    return Any;
}

void* GetOrCreateAndFillPfnDbPageLocked(uint64_t PageOff) {
    auto It = gPfnDbPages.find(PageOff);
    if (It != gPfnDbPages.end() && It->second) {
        auto GenIt = gPfnDbPageGen.find(PageOff);
        if (GenIt != gPfnDbPageGen.end() && GenIt->second == gPfnDbGeneration) {
            return It->second;
        }
        FillPfnDbHostPageLocked(PageOff, (uint8_t*)It->second);
        gPfnDbPageGen[PageOff] = gPfnDbGeneration;
        return It->second;
    }
    uint8_t Scratch[0x1000];
    if (!FillPfnDbHostPageLocked(PageOff, Scratch))
        return nullptr;
    void* Buf = _aligned_malloc(0x1000, 0x1000);
    if (!Buf)
        return nullptr;
    memcpy(Buf, Scratch, 0x1000);
    gPfnDbPages[PageOff] = Buf;
    gPfnDbPageGen[PageOff] = gPfnDbGeneration;
    return Buf;
}

void AddPfnRangeChunks(std::set<uint64_t>& Chunks, uint64_t StartPa, uint64_t EndPa) {
    if (EndPa <= StartPa)
        return;
    const uint64_t StartOff = (StartPa >> 12) * kMmPfnEntrySize;
    uint64_t EndOff = (((EndPa - 1ULL) >> 12) + 1ULL) * kMmPfnEntrySize;
    if (StartOff >= kPfnDatabaseSpanBytes)
        return;
    if (EndOff > kPfnDatabaseSpanBytes)
        EndOff = kPfnDatabaseSpanBytes;
    const uint64_t FirstChunk = (kPfnDatabaseBaseVa + StartOff) & ~0x1FFFFFULL;
    const uint64_t LastChunk = (kPfnDatabaseBaseVa + EndOff - 1ULL) & ~0x1FFFFFULL;
    for (uint64_t ChunkVa = FirstChunk; ChunkVa <= LastChunk; ChunkVa += 0x200000ULL) {
        Chunks.insert(ChunkVa);
        if (ChunkVa == LastChunk)
            break;
    }
}

} // namespace

void RecordPhysPfnInfoLocked(
    uint64_t PhysPagePa,
    uint64_t PteAddress,
    uint64_t PteFrame,
    uint16_t UsedPtes,
    bool OverwriteIfLeaf) {
    PhysPagePa &= ~0xFFFULL;
    if (!PhysPagePa)
        return;
    auto It = gPhysPfnInfo.find(PhysPagePa);
    if (It != gPhysPfnInfo.end()) {
        // Never overwrite an active page-table frame record with a leaf-page entry.
        if (It->second.UsedPtes != 0 && UsedPtes == 0)
            return;
        if (UsedPtes == 0 && !OverwriteIfLeaf)
            return;
        if (It->second.PteAddress == PteAddress &&
            It->second.PteFrame == PteFrame &&
            It->second.UsedPtes == UsedPtes) {
            return;
        }
    }
    gPhysPfnInfo[PhysPagePa] = PfnPageInfo{ PteAddress, PteFrame, UsedPtes };
    ++gPfnDbGeneration;
}

void EnsurePfnDatabaseChunksLocked(ProcessHierarchy& H, uint64_t LowPhysEnd, uint64_t HighPhysEnd) {
    if (gPfnDbLastEnsuredPhysLowEnd == LowPhysEnd &&
        gPfnDbLastEnsuredPhysHighEnd == HighPhysEnd &&
        gPfnDbLastEnsuredInfoSize == gPhysPfnInfo.size() &&
        gPfnDbLastEnsuredInfoSize != 0) {
        return;
    }
    std::set<uint64_t> Chunks;
    // Always include chunk 0 covering CR3 (0x1AD000) and page-table PFNs (0x04000000..).
    Chunks.insert(kPfnDatabaseBaseVa);
    for (const auto& [Pa, Info] : gPhysPfnInfo) {
        (void)Info;
        const uint64_t Off = (Pa >> 12) * kMmPfnEntrySize;
        if (Off < kPfnDatabaseSpanBytes) {
            Chunks.insert((kPfnDatabaseBaseVa + Off) & ~0x1FFFFFULL);
        }
    }
    if (LowPhysEnd > 0x10000000ULL)
        AddPfnRangeChunks(Chunks, 0x10000000ULL, LowPhysEnd);
    if (HighPhysEnd > 0x100000000ULL)
        AddPfnRangeChunks(Chunks, 0x100000000ULL, HighPhysEnd);
    for (uint64_t ChunkVa : Chunks) {
        EnsurePtFor2MbChunkLocked(H, ChunkVa);
    }
    gPfnDbLastEnsuredPhysLowEnd = LowPhysEnd;
    gPfnDbLastEnsuredPhysHighEnd = HighPhysEnd;
    gPfnDbLastEnsuredInfoSize = gPhysPfnInfo.size();
}

void PopulatePfnDatabasePtFrameLocked(PtFrameMeta& Frame, uint64_t Lo, uint64_t Hi) {
    for (uint64_t Va = Lo; Va < Hi; Va += 0x1000ULL) {
        const uint64_t PageOff = Va - kPfnDatabaseBaseVa;
        const uint32_t Idx = (uint32_t)((Va >> 12) & 0x1FFULL);
        void* HostPage = GetOrCreateAndFillPfnDbPageLocked(PageOff);
        if (HostPage) {
            const uint64_t Pte = BuildPteValueForPage(Va, HostPage, UC_PROT_READ | UC_PROT_WRITE);
            Frame.HostEntries[Idx] = Pte;
            if ((Pte & 1ULL) != 0) {
                const uint64_t PteVa = kPteBaseVa + (((Va & 0xFFFFFFFFFFFFULL) >> 12) << 3);
                RecordPhysPfnInfoLocked(Pte & kPtePfnMask, PteVa, Frame.PtPa >> 12, 0u, false);
            }
        } else {
            Frame.HostEntries[Idx] = 0ULL;
        }
    }
}

void ResetPfnDatabaseLocked() {
    for (auto& [PageOff, Ptr] : gPfnDbPages) {
        (void)PageOff;
        if (Ptr)
            _aligned_free(Ptr);
    }
    gPfnDbPages.clear();
    gPfnDbPageGen.clear();
    gPhysPfnInfo.clear();
    gPfnDbGeneration = 1;
    gPfnDbLastEnsuredPhysLowEnd = 0;
    gPfnDbLastEnsuredPhysHighEnd = 0;
    gPfnDbLastEnsuredInfoSize = 0;
}

} // namespace detail

void* ResolvePfnDatabaseVa(uc_engine* Uc, uint64_t PfnVa) {
    if (!IsPfnDatabaseVa(PfnVa))
        return nullptr;
    uint64_t OwnerProcUc = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = detail::ReadActiveCr3ForEngine(Uc, OwnerProcUc);
    EnsureHierarchyForProcess(Cr3Phys, OwnerProcUc);

    const uint64_t PageOff = (PfnVa & ~0xFFFULL) - kPfnDatabaseBaseVa;
    std::lock_guard<std::mutex> Lock(detail::gPtMutex);
    void* HostPage = detail::GetOrCreateAndFillPfnDbPageLocked(PageOff);
    return HostPage ? ((uint8_t*)HostPage + (PfnVa & 0xFFFULL)) : nullptr;
}

bool TryMapPfnDatabasePageOnEngine(uc_engine* Uc, uint64_t PfnVa) {
    if (!Uc || !IsPfnDatabaseVa(PfnVa))
        return false;
    const uint64_t PageVa = PfnVa & ~0xFFFULL;
    void* HostPage = ResolvePfnDatabaseVa(Uc, PageVa);
    if (!HostPage)
        return false;
    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, PageVa, 0x1000ULL);
    return uc_mem_map_ptr(Uc, PageVa, 0x1000ULL, UC_PROT_READ | UC_PROT_WRITE, HostPage) == UC_ERR_OK;
}

} // namespace GuestPageTables
