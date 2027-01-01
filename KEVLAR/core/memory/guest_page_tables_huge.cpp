#include "include/unaligned_io.h"
#include "core/memory/guest_page_tables_internal.h"
#include "core/exec/whp_backend.h"
#include <algorithm>
#include <cstring>
#include <utility>

namespace GuestPageTables {

namespace detail {

namespace {

void SplitAndUnmapSubSpanLocked(uc_engine* Uc, uint64_t LoInclusive, uint64_t HiInclusive, bool& OutChanged) {
    if (LoInclusive > HiInclusive)
        return;

    struct ProtInterval {
        uint64_t Lo;
        uint64_t Hi;
    };
    const uint64_t ExcPage = EXCEPTION_TRAMPOLINE_UC & ~0xFFFULL;
    ProtInterval Prots[5] = {
        { 0ULL, 0xFFFULL },
        { ExcPage, ExcPage + 0xFFFULL },
        { SENTINEL_BASE_UC, SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 1ULL },
        { CFG_STUB_PAGE_UC, CFG_STUB_PAGE_UC + CFG_STUB_PAGE_SIZE - 1ULL },
        { kSelfRefWindowStart, kSelfRefWindowEnd }
    };
    std::sort(std::begin(Prots), std::end(Prots), [](const ProtInterval& A, const ProtInterval& B) {
        return A.Lo < B.Lo;
    });

    uint64_t CurLo = LoInclusive;
    for (const auto& P : Prots) {
        if (P.Hi < CurLo)
            continue;
        if (P.Lo > HiInclusive)
            break;
        if (P.Lo > CurLo) {
            uint64_t SegHi = P.Lo - 1ULL;
            uint64_t Len = (SegHi - CurLo) + 1ULL;
            if (uc_mem_unmap(Uc, CurLo, Len) == UC_ERR_OK) {
                uc_ctl_remove_cache(Uc, CurLo, (SegHi == ~0ULL) ? ~0ULL : (SegHi + 1ULL));
                OutChanged = true;
            }
        }
        if (P.Hi >= HiInclusive)
            return;
        CurLo = P.Hi + 1ULL;
    }

    if (CurLo <= HiInclusive) {
        uint64_t Len = (HiInclusive - CurLo) + 1ULL;
        if (uc_mem_unmap(Uc, CurLo, Len) == UC_ERR_OK) {
            uc_ctl_remove_cache(Uc, CurLo, (HiInclusive == ~0ULL) ? ~0ULL : (HiInclusive + 1ULL));
            OutChanged = true;
        }
    }
}

void EraseRangeOverridesLocked(uint64_t ScopeKey, uint64_t LoInclusive, uint64_t HiInclusive, uc_engine* InitiatingUc) {
    if (auto It = gCr3PteOverrides.find(ScopeKey); It != gCr3PteOverrides.end()) {
        for (auto PIt = It->second.lower_bound(LoInclusive); PIt != It->second.end() && PIt->first <= HiInclusive; ) {
            PIt = It->second.erase(PIt);
        }
    }
    if (auto It = gCr3Blocked2MbChunks.find(ScopeKey); It != gCr3Blocked2MbChunks.end()) {
        for (auto CIt = It->second.begin(); CIt != It->second.end(); ) {
            if (*CIt >= LoInclusive && *CIt <= HiInclusive)
                CIt = It->second.erase(CIt);
            else
                ++CIt;
        }
    }
    if (InitiatingUc) {
        if (auto AIt = gEngineAppliedOverrides.find(InitiatingUc); AIt != gEngineAppliedOverrides.end()) {
            for (auto PIt = AIt->second.lower_bound(LoInclusive); PIt != AIt->second.end() && PIt->first <= HiInclusive; ) {
                PIt = AIt->second.erase(PIt);
            }
        }
    }
}

} // namespace

bool UnmapNonProtectedSpanOnEngineLocked(uc_engine* Uc, uint64_t StartVa, uint64_t EndVa) {
    if (!Uc)
        return false;
    const uint64_t HiInclusive = (EndVa > StartVa) ? (EndVa - 1ULL) : ~0ULL;
    if (StartVa > HiInclusive)
        return false;

    uc_mem_region* Regions = nullptr;
    uint32_t Count = 0;
    if (uc_mem_regions(Uc, &Regions, &Count) != UC_ERR_OK || !Regions) {
        return false;
    }

    struct SpanPair { uint64_t Lo; uint64_t Hi; };
    std::vector<SpanPair> Overlaps;
    for (uint32_t I = 0; I < Count; ++I) {
        if (Regions[I].end < StartVa || Regions[I].begin > HiInclusive)
            continue;
        uint64_t SubLo = (Regions[I].begin > StartVa) ? Regions[I].begin : StartVa;
        uint64_t SubHi = (Regions[I].end < HiInclusive) ? Regions[I].end : HiInclusive;
        if (SubLo <= SubHi) {
            Overlaps.push_back({ SubLo, SubHi });
        }
    }
    uc_free(Regions);

    bool Changed = false;
    for (const auto& S : Overlaps) {
        SplitAndUnmapSubSpanLocked(Uc, S.Lo, S.Hi, Changed);
    }
    return Changed;
}

void DropCachedSelfRefPagesOnEngine(uc_engine* Uc) {
    if (!Uc)
        return;
    std::vector<uint64_t> Cached;
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        auto It = gEngineSelfRefPages.find(Uc);
        if (It != gEngineSelfRefPages.end()) {
            Cached.assign(It->second.begin(), It->second.end());
            gEngineSelfRefPages.erase(It);
        }
    }
    if (!Cached.empty()) {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uint64_t PageVa : Cached) {
            uc_mem_unmap(Uc, PageVa, 0x1000ULL);
        }
    }
}

bool ResolveHierarchicalOverrideLocked(
    uint64_t Cr3Phys,
    uint64_t PageVa,
    EnginePteOverride& OutOverride)
{
    PageVa &= ~0xFFFULL;
    const uint64_t ScopeKey = GetOverrideScopeKey(Cr3Phys, PageVa);

    // 1. Most-specific 4 KB PTE (or materialized 2 MB subpage) override
    if (auto SIt = gCr3PteOverrides.find(ScopeKey); SIt != gCr3PteOverrides.end()) {
        if (auto PIt = SIt->second.find(PageVa); PIt != SIt->second.end()) {
            OutOverride = PIt->second;
            return true;
        }
    }

    // 2. Blocked 2 MB PDE override (PDE.P == 0 or invalid reserved bits)
    const uint64_t Chunk2Mb = PageVa & ~0x1FFFFFULL;
    if (auto B2It = gCr3Blocked2MbChunks.find(ScopeKey); B2It != gCr3Blocked2MbChunks.end()) {
        if (B2It->second.count(Chunk2Mb)) {
            OutOverride = EnginePteOverride{ false, UC_PROT_NONE, nullptr };
            return true;
        }
    }

    // 3. 1 GB PDPTE override (PDPTE.PS == 1 huge page OR PDPTE.P == 0 / reserved-bit fault)
    const uint64_t Chunk1Gb = PageVa & ~0x3FFFFFFFULL;
    if (auto HIt = gCr3Huge1GbOverrides.find(ScopeKey); HIt != gCr3Huge1GbOverrides.end()) {
        if (auto CIt = HIt->second.find(Chunk1Gb); CIt != HIt->second.end()) {
            const Huge1GbOverride& Huge = CIt->second;
            if (!Huge.Present) {
                OutOverride = EnginePteOverride{ false, UC_PROT_NONE, nullptr };
                return true;
            }
            const uint64_t SubPagePa = Huge.HugeBasePa + (PageVa - Chunk1Gb);
            void* HostPage = ProcessVmManager::ResolvePhysAddrToHostPtr(SubPagePa);
            if (!HostPage && ProcessVmManager::IsPhysicalAddressInRam(SubPagePa)) {
                HostPage = ProcessVmManager::EnsureSpecificPhysicalPage(SubPagePa);
            }
            if (!HostPage) {
                OutOverride = EnginePteOverride{ false, UC_PROT_NONE, nullptr };
                return true;
            }
            OutOverride = EnginePteOverride{ true, Huge.Perms, HostPage };
            return true;
        }
    }

    // 4. Blocked 512 GB PML4E slot (PML4E.P == 0 or unpopulated sub-entry of swapped PML4E)
    const uint64_t Slot512Gb = PageVa & ~0x7FFFFFFFFFULL;
    if (auto B5It = gCr3Blocked512GbSlots.find(ScopeKey); B5It != gCr3Blocked512GbSlots.end()) {
        if (B5It->second.count(Slot512Gb)) {
            OutOverride = EnginePteOverride{ false, UC_PROT_NONE, nullptr };
            return true;
        }
    }

    return false;
}

void ApplyPdpteValueToEngine(uc_engine* Uc, uint64_t TargetChunk1GbVa, uint64_t NewPdpte) {
    if (!Uc)
        return;
    TargetChunk1GbVa &= ~0x3FFFFFFFULL;
    const uint64_t ChunkLast = TargetChunk1GbVa + 0x3FFFFFFFULL;
    if (TargetChunk1GbVa >= kSelfRefWindowStart && ChunkLast <= kSelfRefWindowEnd)
        return;

    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    const uint64_t ScopeKey = GetOverrideScopeKey(Cr3Phys, TargetChunk1GbVa);
    const bool ShouldNotifyWhp = (Cr3Phys == 0x1AD000ULL || KevlarBackend::IsCurrentThreadRunningWhp());
    const bool Present = (NewPdpte & 1ULL) != 0;
    const bool IsHugePage = Present && ((NewPdpte & kHugePdptePsBit) != 0);
    const bool RsvdInvalid = IsHugePage && ((NewPdpte & kHugePdpteRsvdMask) != 0);

    DropCachedSelfRefPagesOnEngine(Uc);

    if (!Present || RsvdInvalid) {
        {
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            EraseRangeOverridesLocked(ScopeKey, TargetChunk1GbVa, ChunkLast, Uc);
            gCr3Huge1GbOverrides[ScopeKey][TargetChunk1GbVa] = Huge1GbOverride{ false, 0, UC_PROT_NONE };
            gHugeDirOverrideEpoch++;
            gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetChunk1GbVa, TargetChunk1GbVa + 0x40000000ULL);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetChunk1GbVa, 0x40000000ULL);
        }
        return;
    }

    if (IsHugePage) {
        const uint64_t HugePa = NewPdpte & kHugePdptePfnMask;
        if (!ProcessVmManager::ResolvePhysAddrToHostPtr(HugePa) &&
            !ProcessVmManager::IsPhysicalAddressInRam(HugePa)) {
            return;
        }
        uint32_t NewPerms = UC_PROT_READ;
        if ((NewPdpte & 2ULL) != 0) NewPerms |= UC_PROT_WRITE;
        if ((NewPdpte & (1ULL << 63)) == 0) NewPerms |= UC_PROT_EXEC;

        {
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            EraseRangeOverridesLocked(ScopeKey, TargetChunk1GbVa, ChunkLast, Uc);
            gCr3Huge1GbOverrides[ScopeKey][TargetChunk1GbVa] = Huge1GbOverride{ true, HugePa, NewPerms };
            gHugeDirOverrideEpoch++;
            gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetChunk1GbVa, TargetChunk1GbVa + 0x40000000ULL);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetChunk1GbVa, 0x40000000ULL);
        }
        return;
    }

    // PS == 0: PDPTE points to a 4 KB Page Directory containing 512 PDEs.
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        EraseRangeOverridesLocked(ScopeKey, TargetChunk1GbVa, ChunkLast, Uc);
        gCr3Huge1GbOverrides[ScopeKey].erase(TargetChunk1GbVa);
        for (uint64_t PdIdx = 0; PdIdx < 512ULL; ++PdIdx) {
            gCr3Blocked2MbChunks[ScopeKey].insert(TargetChunk1GbVa + (PdIdx << 21));
        }
        gHugeDirOverrideEpoch++;
        gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
        gHasAnyCr3Overrides.store(true, std::memory_order_release);
        gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
    }
    {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetChunk1GbVa, TargetChunk1GbVa + 0x40000000ULL);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetChunk1GbVa, 0x40000000ULL);
        }
    }

    const uint64_t PdPa = NewPdpte & kPtePfnMask;
    uint64_t PdEntries[512] = {};
    bool HavePd = false;
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        const auto* PdHost = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PdPa);
        if (!PdHost && ProcessVmManager::IsPhysicalAddressInRam(PdPa)) {
            PdHost = (const uint64_t*)ProcessVmManager::EnsureSpecificPhysicalPage(PdPa);
        }
        if (PdHost) {
            memcpy(PdEntries, PdHost, sizeof(PdEntries));
            HavePd = true;
        }
    }
    if (HavePd) {
        for (uint64_t PdIdx = 0; PdIdx < 512ULL; ++PdIdx) {
            if ((PdEntries[PdIdx] & 1ULL) != 0) {
                ApplyPdeValueToEngine(Uc, TargetChunk1GbVa + (PdIdx << 21), PdEntries[PdIdx]);
            }
        }
    }
}

void ApplyPml4eValueToEngine(uc_engine* Uc, uint64_t TargetSlot512GbVa, uint64_t NewPml4e) {
    if (!Uc)
        return;
    TargetSlot512GbVa &= ~0x7FFFFFFFFFULL;
    const uint32_t Pml4Idx = (uint32_t)((TargetSlot512GbVa >> 39) & 0x1FFULL);
    if (Pml4Idx == (uint32_t)kSelfRefPml4Index)
        return;

    const uint64_t SlotLast = TargetSlot512GbVa + 0x7FFFFFFFFFULL;
    const uint64_t EndExclusive = (SlotLast == ~0ULL) ? 0ULL : (SlotLast + 1ULL);
    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    const uint64_t ScopeKey = GetOverrideScopeKey(Cr3Phys, TargetSlot512GbVa);
    const bool ShouldNotifyWhp = (Cr3Phys == 0x1AD000ULL || KevlarBackend::IsCurrentThreadRunningWhp());
    const bool Present = (NewPml4e & 1ULL) != 0;
    const bool RsvdInvalid = Present && ((NewPml4e & kPml4eRsvdPsBit) != 0);

    DropCachedSelfRefPagesOnEngine(Uc);

    if (!Present || RsvdInvalid) {
        {
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            EraseRangeOverridesLocked(ScopeKey, TargetSlot512GbVa, SlotLast, Uc);
            if (auto HIt = gCr3Huge1GbOverrides.find(ScopeKey); HIt != gCr3Huge1GbOverrides.end()) {
                for (auto CIt = HIt->second.begin(); CIt != HIt->second.end(); ) {
                    if (CIt->first >= TargetSlot512GbVa && CIt->first <= SlotLast)
                        CIt = HIt->second.erase(CIt);
                    else
                        ++CIt;
                }
            }
            gCr3Blocked512GbSlots[ScopeKey].insert(TargetSlot512GbVa);
            gHugeDirOverrideEpoch++;
            gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetSlot512GbVa, EndExclusive);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetSlot512GbVa, 0x8000000000ULL);
        }
        return;
    }

    const uint64_t PdptPa = NewPml4e & kPtePfnMask;
    uint64_t PdptEntries[512] = {};
    bool HavePdpt = false;
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        const auto* PdptHost = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PdptPa);
        if (!PdptHost && ProcessVmManager::IsPhysicalAddressInRam(PdptPa)) {
            PdptHost = (const uint64_t*)ProcessVmManager::EnsureSpecificPhysicalPage(PdptPa);
        }
        if (PdptHost) {
            memcpy(PdptEntries, PdptHost, sizeof(PdptEntries));
            HavePdpt = true;
        }
    }

    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        EraseRangeOverridesLocked(ScopeKey, TargetSlot512GbVa, SlotLast, Uc);
        gCr3Blocked512GbSlots[ScopeKey].erase(TargetSlot512GbVa);
        auto& HugeMap = gCr3Huge1GbOverrides[ScopeKey];
        for (uint64_t PdptIdx = 0; PdptIdx < 512ULL; ++PdptIdx) {
            const uint64_t Chunk1GbVa = TargetSlot512GbVa + (PdptIdx << 30);
            if (!HavePdpt || (PdptEntries[PdptIdx] & 1ULL) == 0) {
                HugeMap[Chunk1GbVa] = Huge1GbOverride{ false, 0, UC_PROT_NONE };
            } else {
                HugeMap.erase(Chunk1GbVa);
            }
        }
        gHugeDirOverrideEpoch++;
        gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
        gHasAnyCr3Overrides.store(true, std::memory_order_release);
        gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
    }
    {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetSlot512GbVa, EndExclusive);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetSlot512GbVa, 0x8000000000ULL);
        }
    }

    if (HavePdpt) {
        for (uint64_t PdptIdx = 0; PdptIdx < 512ULL; ++PdptIdx) {
            if ((PdptEntries[PdptIdx] & 1ULL) != 0) {
                ApplyPdpteValueToEngine(Uc, TargetSlot512GbVa + (PdptIdx << 30), PdptEntries[PdptIdx]);
            }
        }
    }
}

} // namespace detail

using namespace GuestPageTables::detail;

void ApplySelfRefWriteThroughBuffer(uc_engine* Uc, uint64_t SelfVa, const void* Data, size_t Size) {
    if (!Uc || !Data || Size == 0)
        return;
    const uint64_t EndInclusive = SelfVa + (uint64_t)Size - 1ULL;
    if (EndInclusive < SelfVa)
        return;
    if (SelfVa > kSelfRefWindowEnd || EndInclusive < kSelfRefWindowStart)
        return;

    const uint8_t* SrcBytes = (const uint8_t*)Data;
    size_t Offset = 0;
    uint64_t CurVa = SelfVa;
    while (Offset < Size) {
        if (CurVa < kSelfRefWindowStart) {
            uint64_t Skip = kSelfRefWindowStart - CurVa;
            if (Skip >= Size - Offset) break;
            CurVa += Skip;
            Offset += (size_t)Skip;
        }
        if (CurVa > kSelfRefWindowEnd)
            break;

        const uint64_t SlotVa = CurVa & ~7ULL;
        const size_t ByteOff = (size_t)(CurVa & 7ULL);
        const size_t ChunkLen = (std::min)(Size - Offset, 8u - ByteOff);

        if (SlotVa != kPxeSelfMapVa) {
            const uint32_t Idx[4] = {
                (uint32_t)((SlotVa >> 39) & 0x1FFULL),
                (uint32_t)((SlotVa >> 30) & 0x1FFULL),
                (uint32_t)((SlotVa >> 21) & 0x1FFULL),
                (uint32_t)((SlotVa >> 12) & 0x1FFULL)
            };

            SelfRefSlotLevel Level = SelfRefSlotLevel::Pte;
            if (Idx[1] != (uint32_t)kSelfRefPml4Index)      Level = SelfRefSlotLevel::Pte;
            else if (Idx[2] != (uint32_t)kSelfRefPml4Index) Level = SelfRefSlotLevel::Pde;
            else if (Idx[3] != (uint32_t)kSelfRefPml4Index) Level = SelfRefSlotLevel::Pdpte;
            else                                            Level = SelfRefSlotLevel::Pml4e;

            uint64_t CurEntry = 0;
            bool Resolved = false;
            {
                std::lock_guard<std::mutex> Lock(gPtMutex);
                uint64_t Owner = EPROCESS_BASE_UC;
                const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
                uint64_t CurPa = Cr3Phys;
                bool WalkOk = true;
                for (int L = 0; L < 4; ++L) {
                    const auto* Tbl = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(CurPa);
                    if (!Tbl) { WalkOk = false; break; }
                    uint64_t Entry = Tbl[Idx[L]];
                    if ((Entry & 1ULL) == 0) { WalkOk = false; break; }
                    if (Level == SelfRefSlotLevel::Pte) {
                        if (L == 1 && (Entry & kPml4eRsvdPsBit) != 0) { WalkOk = false; break; }
                        if (L == 2 && (Entry & kHugePdptePsBit) != 0) { WalkOk = false; break; }
                        if (L == 3 && (Entry & kLargePdePsBit) != 0)  { WalkOk = false; break; }
                    } else if (Level == SelfRefSlotLevel::Pde) {
                        if (L == 2 && (Entry & kPml4eRsvdPsBit) != 0) { WalkOk = false; break; }
                        if (L == 3 && (Entry & kHugePdptePsBit) != 0) { WalkOk = false; break; }
                    } else if (Level == SelfRefSlotLevel::Pdpte) {
                        if (L == 3 && (Entry & kPml4eRsvdPsBit) != 0) { WalkOk = false; break; }
                    }
                    CurPa = Entry & kPtePfnMask;
                }
                if (WalkOk) {
                    auto PtIt = gPtFrames.find(CurPa);
                    if (PtIt != gPtFrames.end() && !PtIt->second.Populated) {
                        PopulatePtFrameRangeLocked(PtIt->second, PtIt->second.ChunkVaBase, PtIt->second.ChunkVaBase + 0x200000ULL);
                    }
                    if (const auto* Leaf = (const uint8_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(CurPa)) {
                        CurEntry = ReadLe<uint64_t>(Leaf + (SlotVa & 0xFF8ULL));
                        Resolved = true;
                    }
                }
            }

            if (Resolved) {
                uint64_t TargetVa = 0;
                switch (Level) {
                case SelfRefSlotLevel::Pte:   TargetVa = ((SlotVa - kPteBaseVa) >> 3) << 12; break;
                case SelfRefSlotLevel::Pde:   TargetVa = ((SlotVa - kPdeBaseVa) >> 3) << 21; break;
                case SelfRefSlotLevel::Pdpte: TargetVa = ((SlotVa - kPpeBaseVa) >> 3) << 30; break;
                case SelfRefSlotLevel::Pml4e: TargetVa = ((SlotVa - kPxeBaseVa) >> 3) << 39; break;
                }
                if ((TargetVa & (1ULL << 47)) != 0)
                    TargetVa |= 0xFFFF000000000000ULL;

                std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
                auto& Vec = gPendingWriteThrough[Uc];
                PendingPteWrite* Existing = nullptr;
                for (auto& Item : Vec) {
                    if (Item.TargetVa == TargetVa && Item.Level == Level) {
                        Existing = &Item;
                        break;
                    }
                }
                uint64_t MergedEntry = Existing ? Existing->NewEntry : CurEntry;
                memcpy((uint8_t*)&MergedEntry + ByteOff, SrcBytes + Offset, ChunkLen);
                if (Existing) {
                    Existing->NewEntry = MergedEntry;
                } else {
                    Vec.push_back(PendingPteWrite{ TargetVa, MergedEntry, Level });
                }
                gHasPendingWriteThrough.store(true, std::memory_order_release);
            }
        }

        if (CurVa > ~0ULL - ChunkLen)
            break;
        CurVa += ChunkLen;
        Offset += ChunkLen;
    }
}

void ApplySelfRefWriteThrough(uc_engine* Uc, uint64_t SelfVa, int Size, uint64_t Value) {
    if (!Uc || Size <= 0 || Size > 8)
        return;
    ApplySelfRefWriteThroughBuffer(Uc, SelfVa, &Value, (size_t)Size);
}

bool FlushPendingWriteThrough(uc_engine* Uc) {
    if (!Uc || !gHasPendingWriteThrough.load(std::memory_order_acquire))
        return false;
    std::vector<PendingPteWrite> Pending;
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        auto It = gPendingWriteThrough.find(Uc);
        if (It != gPendingWriteThrough.end()) {
            Pending.swap(It->second);
            gPendingWriteThrough.erase(It);
        }
        if (gPendingWriteThrough.empty()) {
            gHasPendingWriteThrough.store(false, std::memory_order_release);
        }
    }
    if (Pending.empty())
        return false;
    for (const auto& Item : Pending) {
        switch (Item.Level) {
        case SelfRefSlotLevel::Pte:   ApplyPteValueToEngine(Uc, Item.TargetVa, Item.NewEntry); break;
        case SelfRefSlotLevel::Pde:   ApplyPdeValueToEngine(Uc, Item.TargetVa, Item.NewEntry); break;
        case SelfRefSlotLevel::Pdpte: ApplyPdpteValueToEngine(Uc, Item.TargetVa, Item.NewEntry); break;
        case SelfRefSlotLevel::Pml4e: ApplyPml4eValueToEngine(Uc, Item.TargetVa, Item.NewEntry); break;
        }
    }
    return true;
}

void SyncEnginePageFromGuestPte(uc_engine* Uc, uint64_t TargetVa) {
    if (!Uc) return;
    int64_t Top = ((int64_t)TargetVa) >> 47;
    if (Top != 0 && Top != -1) return;
    const uint64_t TargetPageVa = TargetVa & ~0xFFFULL;
    if (!TargetPageVa || IsSelfRefVa(TargetPageVa)) return;

    uint64_t OwnerProcUc = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, OwnerProcUc);
    SelfRefSlotLevel ActionLevel = SelfRefSlotLevel::Pte;
    bool HaveAction = false;
    uint64_t EntryVal = 0;
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        const uint32_t Idx[4] = {
            (uint32_t)((TargetPageVa >> 39) & 0x1FFULL),
            (uint32_t)((TargetPageVa >> 30) & 0x1FFULL),
            (uint32_t)((TargetPageVa >> 21) & 0x1FFULL),
            (uint32_t)((TargetPageVa >> 12) & 0x1FFULL)
        };
        const auto* Pml4Tbl = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(Cr3Phys);
        if (Pml4Tbl) {
            const uint64_t Pml4e = Pml4Tbl[Idx[0]];
            if ((Pml4e & 1ULL) == 0 || (Pml4e & kPml4eRsvdPsBit) != 0) {
                ActionLevel = SelfRefSlotLevel::Pml4e;
                EntryVal = Pml4e;
                HaveAction = true;
            } else if (const auto* PdptTbl = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(Pml4e & kPtePfnMask)) {
                const uint64_t Pdpte = PdptTbl[Idx[1]];
                if ((Pdpte & 1ULL) == 0 || (Pdpte & kHugePdptePsBit) != 0) {
                    ActionLevel = SelfRefSlotLevel::Pdpte;
                    EntryVal = Pdpte;
                    HaveAction = true;
                } else if (const auto* PdTbl = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(Pdpte & kPtePfnMask)) {
                    const uint64_t Pde = PdTbl[Idx[2]];
                    if ((Pde & 1ULL) == 0 || (Pde & kLargePdePsBit) != 0) {
                        ActionLevel = SelfRefSlotLevel::Pde;
                        EntryVal = Pde;
                        HaveAction = true;
                    } else {
                        const uint64_t PtPa = Pde & kPtePfnMask;
                        const auto* PtTbl = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PtPa);
                        auto PtIt = gPtFrames.find(PtPa);
                        if (PtTbl && (PtIt == gPtFrames.end() || PtIt->second.Populated)) {
                            ActionLevel = SelfRefSlotLevel::Pte;
                            EntryVal = PtTbl[Idx[3]];
                            HaveAction = true;
                        }
                    }
                }
            }
        }
    }

    if (!HaveAction)
        return;
    switch (ActionLevel) {
    case SelfRefSlotLevel::Pml4e: ApplyPml4eValueToEngine(Uc, TargetPageVa & ~0x7FFFFFFFFFULL, EntryVal); break;
    case SelfRefSlotLevel::Pdpte: ApplyPdpteValueToEngine(Uc, TargetPageVa & ~0x3FFFFFFFULL, EntryVal); break;
    case SelfRefSlotLevel::Pde:   ApplyPdeValueToEngine(Uc, TargetPageVa & ~0x1FFFFFULL, EntryVal); break;
    case SelfRefSlotLevel::Pte:   ApplyPteValueToEngine(Uc, TargetPageVa, EntryVal); break;
    }
}

bool IsEnginePageBlockedByGuestPte(uc_engine* Uc, uint64_t PageVa) {
    if (!gHasAnyCr3Overrides.load(std::memory_order_acquire)) return false;
    if (!Uc) Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return false;
    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
    EnginePteOverride Ov{};
    if (!ResolveHierarchicalOverrideLocked(Cr3Phys, PageVa & ~0xFFFULL, Ov))
        return false;
    return !Ov.Present;
}

void* ResolveEnginePteOverrideHostPtr(uc_engine* Uc, uint64_t GuestVa, bool& OutBlocked, uint32_t* OutPerms) {
    OutBlocked = false;
    if (OutPerms) *OutPerms = 0;
    if (!gHasAnyCr3Overrides.load(std::memory_order_acquire) || !GuestVa || IsSelfRefVa(GuestVa)) return nullptr;
    if (!Uc) Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return nullptr;
    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
    EnginePteOverride Ov{};
    if (!ResolveHierarchicalOverrideLocked(Cr3Phys, GuestVa & ~0xFFFULL, Ov))
        return nullptr;
    if (!Ov.Present || !Ov.HostPage) {
        OutBlocked = true;
        return nullptr;
    }
    if (OutPerms) *OutPerms = Ov.Perms;
    return (uint8_t*)Ov.HostPage + (GuestVa & 0xFFFULL);
}

uint64_t GetCr3OverrideEpoch() {
    return gCr3OverrideEpoch.load(std::memory_order_acquire);
}

bool HasAnyCr3Overrides() {
    return gHasAnyCr3Overrides.load(std::memory_order_acquire);
}

void RequestGlobalTlbShootdown() {
    gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
}

void ApplyCr3OverridesToEngine(uc_engine* Uc) {
    if (!Uc)
        return;
    uint64_t ForceEpoch = ~0ULL;
    SyncEngineCr3Overrides(Uc, ForceEpoch);
}

bool SyncEngineCr3Overrides(uc_engine* Uc, uint64_t& InOutSeenEpoch) {
    if (!Uc)
        return false;
    const uint64_t CurEpoch = gCr3OverrideEpoch.load(std::memory_order_acquire);
    if (InOutSeenEpoch == CurEpoch)
        return false;
    if (!gHasAnyCr3Overrides.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        if (gEngineAppliedOverrides.find(Uc) == gEngineAppliedOverrides.end()) {
            InOutSeenEpoch = CurEpoch;
            return false;
        }
    }

    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);

    std::vector<std::pair<uint64_t, EnginePteOverride>> ToApply;
    std::vector<uint64_t> ToRestoreCanonical;
    struct UnmapSpan { uint64_t StartVa; uint64_t EndExclusive; };
    std::vector<UnmapSpan> DirUnmaps;
    bool ForceSyncAll = (InOutSeenEpoch == ~0ULL);

    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        auto& Applied = gEngineAppliedOverrides[Uc];

        std::map<uint64_t, EnginePteOverride> Desired;
        auto CollectScope = [&](uint64_t Key) {
            auto It = gCr3PteOverrides.find(Key);
            if (It == gCr3PteOverrides.end()) return;
            for (const auto& [PVa, Ov] : It->second) {
                if (!IsProtectedEmulatorPage(PVa)) {
                    Desired[PVa] = Ov;
                }
            }
        };
        CollectScope(0ULL);
        if ((Cr3Phys & kPtePfnMask) != 0ULL) {
            CollectScope(Cr3Phys & kPtePfnMask);
        }

        for (auto AIt = Applied.begin(); AIt != Applied.end(); ) {
            if (!Desired.count(AIt->first)) {
                EnginePteOverride HierOv{};
                if (!IsProtectedEmulatorPage(AIt->first) &&
                    ResolveHierarchicalOverrideLocked(Cr3Phys, AIt->first, HierOv) &&
                    HierOv.Present && HierOv.HostPage) {
                    Desired[AIt->first] = HierOv;
                    ++AIt;
                    continue;
                }
                ToRestoreCanonical.push_back(AIt->first);
                AIt = Applied.erase(AIt);
            } else {
                ++AIt;
            }
        }

        for (const auto& [PVa, Ov] : Desired) {
            auto AIt = Applied.find(PVa);
            if (ForceSyncAll || AIt == Applied.end() || !(AIt->second == Ov)) {
                ToApply.emplace_back(PVa, Ov);
                Applied[PVa] = Ov;
            }
        }

        uint64_t& SeenHugeEpoch = gEngineAppliedHugeDirEpoch[Uc];
        if (ForceSyncAll || SeenHugeEpoch != gHugeDirOverrideEpoch) {
            auto CollectDirUnmaps = [&](uint64_t Key) {
                if (auto B2 = gCr3Blocked2MbChunks.find(Key); B2 != gCr3Blocked2MbChunks.end()) {
                    for (uint64_t Base2Mb : B2->second)
                        DirUnmaps.push_back({ Base2Mb, Base2Mb + 0x200000ULL });
                }
                if (auto H1 = gCr3Huge1GbOverrides.find(Key); H1 != gCr3Huge1GbOverrides.end()) {
                    for (const auto& [Base1Gb, Huge] : H1->second) {
                        (void)Huge;
                        DirUnmaps.push_back({ Base1Gb, Base1Gb + 0x40000000ULL });
                    }
                }
                if (auto B5 = gCr3Blocked512GbSlots.find(Key); B5 != gCr3Blocked512GbSlots.end()) {
                    for (uint64_t Base512Gb : B5->second) {
                        uint64_t Last = Base512Gb + 0x7FFFFFFFFFULL;
                        DirUnmaps.push_back({ Base512Gb, (Last == ~0ULL) ? 0ULL : (Last + 1ULL) });
                    }
                }
            };
            CollectDirUnmaps(0ULL);
            if ((Cr3Phys & kPtePfnMask) != 0ULL)
                CollectDirUnmaps(Cr3Phys & kPtePfnMask);
            SeenHugeEpoch = gHugeDirOverrideEpoch;
        }
    }

    InOutSeenEpoch = CurEpoch;
    if (ToApply.empty() && ToRestoreCanonical.empty() && DirUnmaps.empty())
        return false;

    bool AnyChanged = false;
    if (!DirUnmaps.empty()) {
        std::sort(DirUnmaps.begin(), DirUnmaps.end(), [](const UnmapSpan& A, const UnmapSpan& B) {
            return A.StartVa < B.StartVa;
        });
        std::vector<UnmapSpan> Merged;
        Merged.reserve(DirUnmaps.size());
        for (const auto& S : DirUnmaps) {
            if (Merged.empty()) {
                Merged.push_back(S);
                continue;
            }
            UnmapSpan& Back = Merged.back();
            const uint64_t BackEnd = (Back.EndExclusive > Back.StartVa) ? Back.EndExclusive : ~0ULL;
            if (Back.EndExclusive == 0ULL || S.StartVa <= BackEnd) {
                const uint64_t SEnd = (S.EndExclusive > S.StartVa) ? S.EndExclusive : ~0ULL;
                if (S.EndExclusive == 0ULL) Back.EndExclusive = 0ULL;
                else if (Back.EndExclusive != 0ULL && SEnd > BackEnd) Back.EndExclusive = S.EndExclusive;
            } else {
                Merged.push_back(S);
            }
        }
        DropCachedSelfRefPagesOnEngine(Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (const auto& S : Merged) {
            if (UnmapNonProtectedSpanOnEngineLocked(Uc, S.StartVa, S.EndExclusive)) {
                AnyChanged = true;
            }
        }
    }

    for (uint64_t PageVa : ToRestoreCanonical) {
        if (IsEnginePageBlockedByGuestPte(Uc, PageVa)) {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            if (uc_mem_unmap(Uc, PageVa, 0x1000ULL) == UC_ERR_OK) AnyChanged = true;
            uc_ctl_remove_cache(Uc, PageVa, PageVa + 0x1000ULL);
            continue;
        }
        uint32_t CanonPerms = UC_PROT_ALL;
        void* CanonHost = ProcessVmManager::ResolveVaForProcessNoSelfRef(
            (PageVa >= 0xFFFF800000000000ULL) ? EPROCESS_BASE_UC : Owner, PageVa, CanonPerms);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_mem_unmap(Uc, PageVa, 0x1000ULL);
        if (CanonHost && CanonPerms != UC_PROT_NONE) {
            uc_mem_map_ptr(Uc, PageVa, 0x1000ULL, CanonPerms, CanonHost);
        }
        uc_ctl_remove_cache(Uc, PageVa, PageVa + 0x1000ULL);
        AnyChanged = true;
    }

    if (!ToApply.empty()) {
        std::sort(ToApply.begin(), ToApply.end(), [](const auto& A, const auto& B) { return A.first < B.first; });
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (size_t I = 0; I < ToApply.size(); ) {
            const uint64_t StartVa = ToApply[I].first;
            const EnginePteOverride& First = ToApply[I].second;
            size_t Run = 1;
            while (I + Run < ToApply.size()) {
                const uint64_t NextVa = ToApply[I + Run].first;
                const EnginePteOverride& Next = ToApply[I + Run].second;
                if (NextVa != StartVa + ((uint64_t)Run << 12) || Next.Present != First.Present || Next.Perms != First.Perms)
                    break;
                if (First.Present && (!First.HostPage || (uint8_t*)Next.HostPage != (uint8_t*)First.HostPage + ((uint64_t)Run << 12)))
                    break;
                ++Run;
            }
            const uint64_t Span = (uint64_t)Run << 12;
            if (uc_mem_unmap(Uc, StartVa, Span) != UC_ERR_OK) {
                for (size_t K = 0; K < Run; ++K) uc_mem_unmap(Uc, StartVa + ((uint64_t)K << 12), 0x1000ULL);
            }
            if (First.Present && First.HostPage) {
                uc_mem_map_ptr(Uc, StartVa, Span, First.Perms, First.HostPage);
            }
            uc_ctl_remove_cache(Uc, StartVa, StartVa + Span);
            AnyChanged = true;
            I += Run;
        }
    }

    return AnyChanged;
}

bool TryMapCr3OverridePageOnEngine(uc_engine* Uc, uint64_t PageVa, uint32_t& OutPerms) {
    OutPerms = UC_PROT_NONE;
    PageVa &= ~0xFFFULL;
    if (!Uc || !gHasAnyCr3Overrides.load(std::memory_order_acquire) || !PageVa || IsSelfRefVa(PageVa) || IsProtectedEmulatorPage(PageVa))
        return false;
    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    EnginePteOverride Ov{};
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        if (!ResolveHierarchicalOverrideLocked(Cr3Phys, PageVa, Ov) || !Ov.Present || !Ov.HostPage)
            return false;
        gEngineAppliedOverrides[Uc][PageVa] = Ov;
    }
    OutPerms = Ov.Perms;
    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, PageVa, 0x1000ULL);
    return (uc_mem_map_ptr(Uc, PageVa, 0x1000ULL, Ov.Perms, Ov.HostPage) == UC_ERR_OK);
}

void InvalidateEngineSelfRefMappings(uc_engine* Uc, bool DoUnmap) {
    if (!Uc) {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        gEngineSelfRefPages.clear();
        gEngineAppliedOverrides.clear();
        gEngineAppliedHugeDirEpoch.clear();
        gPendingWriteThrough.clear();
        gHasPendingWriteThrough.store(false, std::memory_order_release);
        return;
    }
    std::vector<uint64_t> Pages;
    std::vector<uint64_t> OverriddenPages;
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        gPendingWriteThrough.erase(Uc);
        if (gPendingWriteThrough.empty()) {
            gHasPendingWriteThrough.store(false, std::memory_order_release);
        }
        auto It = gEngineSelfRefPages.find(Uc);
        if (It != gEngineSelfRefPages.end()) {
            Pages.assign(It->second.begin(), It->second.end());
            gEngineSelfRefPages.erase(It);
        }
        auto OvIt = gEngineAppliedOverrides.find(Uc);
        if (OvIt != gEngineAppliedOverrides.end()) {
            OverriddenPages.reserve(OvIt->second.size());
            for (const auto& [PVa, Ov] : OvIt->second) {
                (void)Ov;
                OverriddenPages.push_back(PVa);
            }
            gEngineAppliedOverrides.erase(OvIt);
        }
        gEngineAppliedHugeDirEpoch.erase(Uc);
    }
    if (DoUnmap && (!Pages.empty() || !OverriddenPages.empty())) {
        uint64_t Owner = ProcessVmManager::GetCurrentProcessSpaceUc();
        for (uint64_t PageVa : OverriddenPages) {
            uint32_t CanonPerms = UC_PROT_ALL;
            void* CanonHost = ProcessVmManager::ResolveVaForProcessNoSelfRef(
                (PageVa >= 0xFFFF800000000000ULL) ? EPROCESS_BASE_UC : Owner, PageVa, CanonPerms);
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            uc_mem_unmap(Uc, PageVa, 0x1000ULL);
            if (CanonHost && CanonPerms != UC_PROT_NONE) {
                uc_mem_map_ptr(Uc, PageVa, 0x1000ULL, CanonPerms, CanonHost);
            }
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uint64_t PageVa : Pages) {
            uc_mem_unmap(Uc, PageVa, 0x1000ULL);
        }
    }
}

} // namespace GuestPageTables
