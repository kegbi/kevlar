#include "include/unaligned_io.h"
#include "core/memory/guest_page_tables_internal.h"
#include "core/exec/whp_backend.h"
#include <PEMapper/pefile.h>
#include <algorithm>
#include <cstring>

namespace GuestPageTables {

namespace detail {

std::mutex gPtMutex;
std::unordered_map<uint64_t, uint64_t> gPidToCr3;
uint64_t gNextProcessCr3Pa = 0x2AE000ULL;

std::unordered_map<uint32_t, uint64_t> gSharedKernelPdpts;
std::unordered_map<uint64_t, uint64_t> gSharedKernelChunkPts;
std::unordered_map<uint64_t, ProcessHierarchy> gHierarchies;
std::unordered_set<uint64_t> gDirectoryTablePages;
std::unordered_map<uint64_t, PtFrameMeta> gPtFrames;

std::atomic<uint64_t> gMappingTopologyEpoch{ 1 };
std::mutex gSelfRefMapLock;
std::unordered_map<uc_engine*, std::unordered_set<uint64_t>> gEngineSelfRefPages;
std::atomic<bool> gHasAnyCr3Overrides{ false };
std::atomic<uint64_t> gCr3OverrideEpoch{ 0 };
uint64_t gHugeDirOverrideEpoch = 0;

std::unordered_map<uint64_t, std::map<uint64_t, EnginePteOverride>> gCr3PteOverrides;
std::unordered_map<uint64_t, std::unordered_set<uint64_t>> gCr3Blocked2MbChunks;
std::unordered_map<uint64_t, std::unordered_map<uint64_t, Huge1GbOverride>> gCr3Huge1GbOverrides;
std::unordered_map<uint64_t, std::unordered_set<uint64_t>> gCr3Blocked512GbSlots;

std::unordered_map<uc_engine*, std::map<uint64_t, EnginePteOverride>> gEngineAppliedOverrides;
std::unordered_map<uc_engine*, uint64_t> gEngineAppliedHugeDirEpoch;

std::atomic<bool> gHasPendingWriteThrough{ false };
std::unordered_map<uc_engine*, std::vector<PendingPteWrite>> gPendingWriteThrough;

namespace {

struct RawVaRange {
    uint64_t Base = 0;
    uint64_t Size = 0;
};

void CollectMappedVaRangesOutsideLock(uint64_t OwnerProcUc, std::vector<RawVaRange>& OutRanges) {
    OutRanges.clear();
    {
        std::shared_lock<std::shared_mutex> RGuard(UnicornEmu::RegionsLock);
        OutRanges.reserve(UnicornEmu::MappedRegions.size() + 32);
        for (const auto& R : UnicornEmu::MappedRegions) {
            if (!R.HostPtr || R.Size == 0 || IsSelfRefVa(R.UcBase)) continue;
            OutRanges.push_back({ R.UcBase & ~0xFFFULL, PAGE_ALIGN_UP(R.Size + (R.UcBase & 0xFFFULL)) });
        }
    }
    {
        std::shared_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
        for (const auto& [Base, Info] : UnicornMem::Allocations) {
            if (!Info.HostPtr || Info.Size == 0 || IsSelfRefVa(Base)) continue;
            OutRanges.push_back({ Base & ~0xFFFULL, PAGE_ALIGN_UP(Info.Size + (Base & 0xFFFULL)) });
        }
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (!Mod.Pe || Mod.Size == 0 || !Mod.Pe->GetMappedImageBase()) continue;
        OutRanges.push_back({ Mod.UcBase & ~0xFFFULL, PAGE_ALIGN_UP(Mod.Size) });
    }
    std::vector<ProcessVmManager::GuestUserMappingSpan> UserSpans;
    ProcessVmManager::CollectProcessUserMappings(OwnerProcUc, UserSpans);
    for (const auto& S : UserSpans) {
        if (S.Size == 0 || IsSelfRefVa(S.Base)) continue;
        OutRanges.push_back({ S.Base & ~0xFFFULL, PAGE_ALIGN_UP(S.Size) });
    }
}

} // namespace

uint64_t BuildPteValueForPage(uint64_t PageVa, void* HostPagePtr, uint32_t UcPerms) {
    if (!HostPagePtr || UcPerms == UC_PROT_NONE)
        return 0ULL;
    uint64_t PhysPage = ProcessVmManager::GetPhysicalAddressForHostPtr(HostPagePtr) & kPtePfnMask;
    if (!PhysPage)
        return 0ULL;
    uint64_t Pte = PhysPage | 0x01ULL /*P*/ | 0x20ULL /*A*/;
    if ((UcPerms & UC_PROT_WRITE) != 0)
        Pte |= 0x02ULL /*RW*/ | 0x40ULL /*D*/;
    if (PageVa < 0x0000800000000000ULL)
        Pte |= 0x04ULL /*US*/;
    else
        Pte |= 0x100ULL /*G*/;
    if ((UcPerms & UC_PROT_EXEC) == 0)
        Pte |= (1ULL << 63) /*NX*/;
    return Pte;
}

void EnsurePtFor2MbChunkLocked(ProcessHierarchy& H, uint64_t ChunkVaBase) {
    ChunkVaBase &= ~0x1FFFFFULL;
    if (IsSelfRefVa(ChunkVaBase))
        return;

    const uint32_t Pml4Idx = (uint32_t)((ChunkVaBase >> 39) & 0x1FFULL);
    const uint32_t PdptIdx = (uint32_t)((ChunkVaBase >> 30) & 0x1FFULL);
    const uint32_t PdIdx   = (uint32_t)((ChunkVaBase >> 21) & 0x1FFULL);
    if (Pml4Idx == (uint32_t)kSelfRefPml4Index)
        return;

    const bool IsUser = (Pml4Idx < 256u);
    const uint64_t DirFlags = 0x01ULL /*P*/ | 0x02ULL /*RW*/ | 0x20ULL /*A*/ | 0x40ULL /*D*/ | (IsUser ? 0x04ULL /*US*/ : 0ULL);

    uint64_t PdptPa = 0;
    if (!IsUser) {
        auto KIt = gSharedKernelPdpts.find(Pml4Idx);
        if (KIt != gSharedKernelPdpts.end()) {
            PdptPa = KIt->second;
        }
    }
    if (!PdptPa && (H.Pml4Host[Pml4Idx] & 1ULL) != 0) {
        PdptPa = H.Pml4Host[Pml4Idx] & kPtePfnMask;
    }
    if (!PdptPa) {
        void* PdptHost = nullptr;
        PdptPa = ProcessVmManager::AllocatePageTablePhysicalPage(PdptHost);
        if (!PdptPa || !PdptHost) return;
        gDirectoryTablePages.insert(PdptPa);
        if (!IsUser) {
            gSharedKernelPdpts[Pml4Idx] = PdptPa;
            for (auto& [OtherCr3, OtherH] : gHierarchies) {
                (void)OtherCr3;
                if (OtherH.Pml4Host) OtherH.Pml4Host[Pml4Idx] = PdptPa | DirFlags;
            }
        }
    }
    if ((H.Pml4Host[Pml4Idx] & 1ULL) == 0) {
        H.Pml4Host[Pml4Idx] = PdptPa | DirFlags;
    } else {
        PdptPa = H.Pml4Host[Pml4Idx] & kPtePfnMask;
    }
    RecordPhysPfnInfoLocked(PdptPa, kPxeBaseVa + ((uint64_t)Pml4Idx << 3), H.Cr3Phys >> 12, 1u, true);

    auto* PdptHost = (uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PdptPa);
    if (!PdptHost) return;

    // Preserve any guest-installed 1 GB huge-page PDPTE (PDPTE.PS == 1).
    if ((PdptHost[PdptIdx] & 1ULL) != 0 && (PdptHost[PdptIdx] & kHugePdptePsBit) != 0)
        return;

    uint64_t PdPa = (PdptHost[PdptIdx] & 1ULL) ? (PdptHost[PdptIdx] & kPtePfnMask) : 0ULL;
    if (!PdPa) {
        void* PdHostPtr = nullptr;
        PdPa = ProcessVmManager::AllocatePageTablePhysicalPage(PdHostPtr);
        if (!PdPa || !PdHostPtr) return;
        gDirectoryTablePages.insert(PdPa);
        PdptHost[PdptIdx] = PdPa | DirFlags;
    }
    RecordPhysPfnInfoLocked(PdPa, kPpeBaseVa + ((((uint64_t)Pml4Idx << 9) | (uint64_t)PdptIdx) << 3), PdptPa >> 12, 1u, true);

    auto* PdHost = (uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PdPa);
    if (!PdHost) return;

    // Preserve any guest-installed 2 MB large-page PDE (PDE.PS == 1).
    if ((PdHost[PdIdx] & 1ULL) != 0 && (PdHost[PdIdx] & kLargePdePsBit) != 0)
        return;

    uint64_t PtPa = (PdHost[PdIdx] & 1ULL) ? (PdHost[PdIdx] & kPtePfnMask) : 0ULL;
    if (!PtPa) {
        void* PtHostPtr = nullptr;
        PtPa = ProcessVmManager::AllocatePageTablePhysicalPage(PtHostPtr);
        if (!PtPa || !PtHostPtr) return;
        PdHost[PdIdx] = PtPa | DirFlags;

        PtFrameMeta Meta{};
        Meta.PtPa = PtPa;
        Meta.HostEntries = (uint64_t*)PtHostPtr;
        Meta.ChunkVaBase = ChunkVaBase;
        Meta.OwnerProcUc = IsUser ? H.OwnerProcUc : EPROCESS_BASE_UC;
        Meta.Populated = false;
        gPtFrames[PtPa] = Meta;

        if (!IsUser) {
            gSharedKernelChunkPts[ChunkVaBase >> 21] = PtPa;
        } else {
            H.ChunkToPtPa[ChunkVaBase >> 21] = PtPa;
        }
    }
    RecordPhysPfnInfoLocked(PtPa, kPdeBaseVa + (((ChunkVaBase & 0xFFFFFFFFFFFFULL) >> 21) << 3), PdPa >> 12, 1u, true);
}

namespace {

ProcessHierarchy& EnsureProcessRootLocked(uint64_t Cr3Phys, uint64_t OwnerProcUc) {
    if (!Cr3Phys) Cr3Phys = 0x1AD000ULL;
    if (!OwnerProcUc) OwnerProcUc = (Cr3Phys == 0x1AD000ULL) ? EPROCESS_BASE_UC : ProcessVmManager::GetCurrentProcessSpaceUc();
    auto It = gHierarchies.find(Cr3Phys);
    if (It != gHierarchies.end() && It->second.Pml4Host) {
        if (OwnerProcUc != EPROCESS_BASE_UC && It->second.OwnerProcUc == EPROCESS_BASE_UC && Cr3Phys != 0x1AD000ULL) {
            It->second.OwnerProcUc = OwnerProcUc;
        }
        return It->second;
    }

    auto* Pml4Host = (uint64_t*)ProcessVmManager::EnsureSpecificPhysicalPage(Cr3Phys);
    ProcessHierarchy H{};
    H.Cr3Phys = Cr3Phys;
    H.OwnerProcUc = OwnerProcUc;
    H.Pml4Host = Pml4Host;
    gDirectoryTablePages.insert(Cr3Phys);

    if (Pml4Host) {
        Pml4Host[kSelfRefPml4Index] = Cr3Phys | 0x8000000000000063ULL;
        const uint64_t KernDirFlags = 0x01ULL | 0x02ULL | 0x20ULL | 0x40ULL;
        for (const auto& [KSlot, KPdptPa] : gSharedKernelPdpts) {
            if (KSlot != kSelfRefPml4Index && KSlot < 512u) {
                Pml4Host[KSlot] = KPdptPa | KernDirFlags;
            }
        }
        RecordPhysPfnInfoLocked(Cr3Phys, kPxeSelfMapVa, Cr3Phys >> 12, 1u, true);
    }
    auto Ins = gHierarchies.emplace(Cr3Phys, std::move(H));
    return Ins.first->second;
}

} // namespace

uint64_t ReadActiveCr3ForEngine(uc_engine* Uc, uint64_t& OutOwnerProcUc) {
    if (!Uc) {
        Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    }
    OutOwnerProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    if (Uc) {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase >= 0xFFFF800000000000ULL) {
            if (const auto* KpcrHost = (const uint8_t*)UnicornMem::UcToHost(GsBase)) {
                const uint64_t EthUc = ReadLe<uint64_t>(KpcrHost + 0x188);
                if (const auto* EthHost = (const _ETHREAD*)UnicornMem::UcToHost(EthUc)) {
                    if (EthHost->Tcb.ApcState.Process) {
                        OutOwnerProcUc = (uint64_t)EthHost->Tcb.ApcState.Process;
                    }
                }
            }
        }
    }
    uint64_t Cr3 = 0x1AD002ULL;
    if (Uc && uc_reg_read(Uc, UC_X86_REG_CR3, &Cr3) == UC_ERR_OK && (Cr3 & kPtePfnMask) != 0) {
        return Cr3 & kPtePfnMask;
    }
    return 0x1AD000ULL;
}

void PopulatePtFrameRangeLocked(PtFrameMeta& Frame, uint64_t SubStartVa, uint64_t SubEndVa) {
    if (!Frame.HostEntries)
        return;
    const uint64_t ChunkStart = Frame.ChunkVaBase;
    const uint64_t ChunkEnd = ChunkStart + 0x200000ULL;
    uint64_t Lo = (SubStartVa > ChunkStart) ? (SubStartVa & ~0xFFFULL) : ChunkStart;
    uint64_t Hi = (SubEndVa < ChunkEnd) ? PAGE_ALIGN_UP(SubEndVa) : ChunkEnd;
    if (Hi <= Lo)
        return;

    if (IsPfnDatabaseVa(ChunkStart)) {
        PopulatePfnDatabasePtFrameLocked(Frame, Lo, Hi);
        if (Lo == ChunkStart && Hi == ChunkEnd)
            Frame.Populated = true;
        return;
    }

    const uint64_t Owner = (ChunkStart >= 0xFFFF800000000000ULL) ? EPROCESS_BASE_UC : Frame.OwnerProcUc;
    for (uint64_t Va = Lo; Va < Hi; Va += 0x1000ULL) {
        uint32_t Idx = (uint32_t)((Va >> 12) & 0x1FFULL);
        uint32_t Perms = UC_PROT_ALL;
        void* HostPage = ProcessVmManager::ResolveVaForProcessNoSelfRef(Owner, Va, Perms);
        const uint64_t Pte = BuildPteValueForPage(Va, HostPage, Perms);
        Frame.HostEntries[Idx] = Pte;
        if ((Pte & 1ULL) != 0) {
            const uint64_t LeafPa = Pte & kPtePfnMask;
            const uint64_t LeafPteVa = kPteBaseVa + (((Va & 0xFFFFFFFFFFFFULL) >> 12) << 3);
            RecordPhysPfnInfoLocked(LeafPa, LeafPteVa, Frame.PtPa >> 12, 0u, Va >= 0xFFFF800000000000ULL);
        }
    }
    if (Lo == ChunkStart && Hi == ChunkEnd)
        Frame.Populated = true;
}

void ApplyPteValueToEngine(uc_engine* Uc, uint64_t TargetPageVa, uint64_t NewPte) {
    if (!Uc || IsProtectedEmulatorPage(TargetPageVa)) {
        return;
    }
    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    const uint64_t ScopeKey = GetOverrideScopeKey(Cr3Phys, TargetPageVa);
    if ((NewPte & 1ULL) == 0) {
        {
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            EnginePteOverride BlockedOv{ false, UC_PROT_NONE, nullptr };
            gCr3PteOverrides[ScopeKey][TargetPageVa] = BlockedOv;
            gEngineAppliedOverrides[Uc][TargetPageVa] = BlockedOv;
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_mem_unmap(Uc, TargetPageVa, 0x1000ULL);
        uc_ctl_remove_cache(Uc, TargetPageVa, TargetPageVa + 0x1000ULL);
        KevlarBackend::NotifyWhpPageOverride(TargetPageVa, false, nullptr, 0);
        return;
    }

    const uint64_t NewPa = NewPte & kPtePfnMask;
    void* NewHostPage = ProcessVmManager::ResolvePhysAddrToHostPtr(NewPa);
    if (!NewHostPage && ProcessVmManager::IsPhysicalAddressInRam(NewPa)) {
        NewHostPage = ProcessVmManager::EnsureSpecificPhysicalPage(NewPa);
    }
    if (!NewHostPage)
        return;

    uint32_t NewPerms = UC_PROT_READ;
    if ((NewPte & 2ULL) != 0) NewPerms |= UC_PROT_WRITE;
    if ((NewPte & (1ULL << 63)) == 0) NewPerms |= UC_PROT_EXEC;

    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        EnginePteOverride PresentOv{ true, NewPerms, NewHostPage };
        gCr3PteOverrides[ScopeKey][TargetPageVa] = PresentOv;
        gEngineAppliedOverrides[Uc][TargetPageVa] = PresentOv;
        gHasAnyCr3Overrides.store(true, std::memory_order_release);
        gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
    }
    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
    uc_mem_unmap(Uc, TargetPageVa, 0x1000ULL);
    uc_mem_map_ptr(Uc, TargetPageVa, 0x1000ULL, NewPerms, NewHostPage);
    uc_ctl_remove_cache(Uc, TargetPageVa, TargetPageVa + 0x1000ULL);
    KevlarBackend::NotifyWhpPageOverride(TargetPageVa, true, NewHostPage, NewPerms);
}

void ApplyPdeValueToEngine(uc_engine* Uc, uint64_t TargetChunk2MbVa, uint64_t NewPde) {
    if (!Uc)
        return;
    TargetChunk2MbVa &= ~0x1FFFFFULL;
    if (IsSelfRefVa(TargetChunk2MbVa))
        return;

    uint64_t Owner = EPROCESS_BASE_UC;
    const uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, Owner);
    const uint64_t ScopeKey = GetOverrideScopeKey(Cr3Phys, TargetChunk2MbVa);
    const bool ShouldNotifyWhp = (Cr3Phys == 0x1AD000ULL || KevlarBackend::IsCurrentThreadRunningWhp());
    const bool Present = (NewPde & 1ULL) != 0;
    const bool IsLargePage = Present && ((NewPde & kLargePdePsBit) != 0);
    const bool RsvdInvalid = IsLargePage && ((NewPde & kLargePdeRsvdMask) != 0);

    if (!Present || RsvdInvalid) {
        {
            const uint64_t ChunkEnd = TargetChunk2MbVa + 0x200000ULL;
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            auto& OvMap = gCr3PteOverrides[ScopeKey];
            for (auto It = OvMap.lower_bound(TargetChunk2MbVa); It != OvMap.end() && It->first < ChunkEnd; ) {
                It = OvMap.erase(It);
            }
            auto& AppMap = gEngineAppliedOverrides[Uc];
            for (auto It = AppMap.lower_bound(TargetChunk2MbVa); It != AppMap.end() && It->first < ChunkEnd; ) {
                It = AppMap.erase(It);
            }
            gCr3Blocked2MbChunks[ScopeKey].insert(TargetChunk2MbVa);
            gHugeDirOverrideEpoch++;
            gEngineAppliedHugeDirEpoch[Uc] = gHugeDirOverrideEpoch;
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }
        DropCachedSelfRefPagesOnEngine(Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetChunk2MbVa, TargetChunk2MbVa + 0x200000ULL);
        if (ShouldNotifyWhp) {
            KevlarBackend::NotifyWhpRangeUnmap(TargetChunk2MbVa, 0x200000ULL);
        }
        return;
    }

    if (IsLargePage) {
        const uint64_t LargePa = NewPde & kLargePdePfnMask;
        if (!ProcessVmManager::ResolvePhysAddrToHostPtr(LargePa) &&
            !ProcessVmManager::IsPhysicalAddressInRam(LargePa)) {
            return;
        }
        std::vector<void*> HostPages;
        if (!ProcessVmManager::ResolveOrCreatePhysPages(LargePa, 0x200000ULL, HostPages) ||
            HostPages.size() != 512u) {
            return;
        }

        uint32_t NewPerms = UC_PROT_READ;
        if ((NewPde & 2ULL) != 0) NewPerms |= UC_PROT_WRITE;
        if ((NewPde & (1ULL << 63)) == 0) NewPerms |= UC_PROT_EXEC;

        {
            std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
            gCr3Blocked2MbChunks[ScopeKey].erase(TargetChunk2MbVa);
            auto& OvMap = gCr3PteOverrides[ScopeKey];
            auto& Applied = gEngineAppliedOverrides[Uc];
            for (size_t I = 0; I < 512u; ++I) {
                uint64_t PageVa = TargetChunk2MbVa + ((uint64_t)I << 12);
                if (!IsProtectedEmulatorPage(PageVa)) {
                    EnginePteOverride Ov{ true, NewPerms, HostPages[I] };
                    OvMap[PageVa] = Ov;
                    Applied[PageVa] = Ov;
                }
            }
            gHasAnyCr3Overrides.store(true, std::memory_order_release);
            gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        }

        DropCachedSelfRefPagesOnEngine(Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        UnmapNonProtectedSpanOnEngineLocked(Uc, TargetChunk2MbVa, TargetChunk2MbVa + 0x200000ULL);
        size_t RunStart = 0;
        while (RunStart < 512u) {
            uint64_t StartVa = TargetChunk2MbVa + ((uint64_t)RunStart << 12);
            if (IsProtectedEmulatorPage(StartVa) || !HostPages[RunStart]) {
                ++RunStart;
                continue;
            }
            uint8_t* RunHost = (uint8_t*)HostPages[RunStart];
            size_t RunLen = 1;
            while (RunStart + RunLen < 512u) {
                uint64_t NextVa = TargetChunk2MbVa + ((uint64_t)(RunStart + RunLen) << 12);
                if (IsProtectedEmulatorPage(NextVa) ||
                    (uint8_t*)HostPages[RunStart + RunLen] != RunHost + ((uint64_t)RunLen << 12)) {
                    break;
                }
                ++RunLen;
            }
            uc_mem_map_ptr(Uc, StartVa, (uint64_t)RunLen << 12, NewPerms, RunHost);
            RunStart += RunLen;
        }
        uc_ctl_remove_cache(Uc, TargetChunk2MbVa, TargetChunk2MbVa + 0x200000ULL);
        if (ShouldNotifyWhp) {
            std::vector<KevlarBackend::WhpPageOverrideItem> Batch;
            Batch.reserve(512u);
            for (size_t I = 0; I < 512u; ++I) {
                const uint64_t PageVa = TargetChunk2MbVa + ((uint64_t)I << 12);
                if (!IsProtectedEmulatorPage(PageVa) && HostPages[I]) {
                    Batch.push_back({ PageVa, true, HostPages[I], NewPerms });
                }
            }
            if (!Batch.empty()) {
                KevlarBackend::NotifyWhpPageOverridesBatch(Batch.data(), Batch.size());
            }
        }
        return;
    }

    // PS == 0: PDE points to a 4 KB Page Table containing 512 4-KB PTEs.
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        gCr3Blocked2MbChunks[ScopeKey].erase(TargetChunk2MbVa);
    }
    DropCachedSelfRefPagesOnEngine(Uc);
    const uint64_t PtPa = NewPde & kPtePfnMask;
    uint64_t PtEntries[512] = {};
    bool HavePt = false;
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        auto PtIt = gPtFrames.find(PtPa);
        if (PtIt != gPtFrames.end() && !PtIt->second.Populated) {
            PopulatePtFrameRangeLocked(PtIt->second, PtIt->second.ChunkVaBase, PtIt->second.ChunkVaBase + 0x200000ULL);
        }
        const auto* PtHost = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(PtPa);
        if (!PtHost && ProcessVmManager::IsPhysicalAddressInRam(PtPa)) {
            PtHost = (const uint64_t*)ProcessVmManager::EnsureSpecificPhysicalPage(PtPa);
        }
        if (PtHost) {
            memcpy(PtEntries, PtHost, sizeof(PtEntries));
            HavePt = true;
        }
    }
    if (HavePt) {
        struct PendingPage {
            uint64_t Va;
            bool Present;
            uint32_t Perms;
            void* HostPage;
        };
        std::vector<PendingPage> Resolved;
        Resolved.reserve(512u);
        for (uint64_t I = 0; I < 512ULL; ++I) {
            const uint64_t PageVa = TargetChunk2MbVa + (I << 12);
            if (IsProtectedEmulatorPage(PageVa))
                continue;
            const uint64_t NewPte = PtEntries[I];
            if ((NewPte & 1ULL) == 0) {
                Resolved.push_back({ PageVa, false, UC_PROT_NONE, nullptr });
                continue;
            }
            const uint64_t NewPa = NewPte & kPtePfnMask;
            void* NewHostPage = ProcessVmManager::ResolvePhysAddrToHostPtr(NewPa);
            if (!NewHostPage && ProcessVmManager::IsPhysicalAddressInRam(NewPa)) {
                NewHostPage = ProcessVmManager::EnsureSpecificPhysicalPage(NewPa);
            }
            if (!NewHostPage)
                continue;
            uint32_t NewPerms = UC_PROT_READ;
            if ((NewPte & 2ULL) != 0) NewPerms |= UC_PROT_WRITE;
            if ((NewPte & (1ULL << 63)) == 0) NewPerms |= UC_PROT_EXEC;
            Resolved.push_back({ PageVa, true, NewPerms, NewHostPage });
        }
        if (!Resolved.empty()) {
            {
                std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
                auto& OvMap = gCr3PteOverrides[ScopeKey];
                auto& Applied = gEngineAppliedOverrides[Uc];
                for (const auto& P : Resolved) {
                    EnginePteOverride Ov{ P.Present, P.Perms, P.HostPage };
                    OvMap[P.Va] = Ov;
                    Applied[P.Va] = Ov;
                }
                gHasAnyCr3Overrides.store(true, std::memory_order_release);
                gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
            }
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            for (size_t I = 0; I < Resolved.size(); ) {
                const auto& First = Resolved[I];
                size_t Run = 1;
                while (I + Run < Resolved.size()) {
                    const auto& Next = Resolved[I + Run];
                    if (Next.Va != First.Va + ((uint64_t)Run << 12) ||
                        Next.Present != First.Present ||
                        Next.Perms != First.Perms) {
                        break;
                    }
                    if (First.Present &&
                        (uint8_t*)Next.HostPage != (uint8_t*)First.HostPage + ((uint64_t)Run << 12)) {
                        break;
                    }
                    ++Run;
                }
                const uint64_t Span = (uint64_t)Run << 12;
                if (uc_mem_unmap(Uc, First.Va, Span) != UC_ERR_OK) {
                    for (size_t K = 0; K < Run; ++K)
                        uc_mem_unmap(Uc, First.Va + ((uint64_t)K << 12), 0x1000ULL);
                }
                if (First.Present) {
                    uc_mem_map_ptr(Uc, First.Va, Span, First.Perms, First.HostPage);
                }
                I += Run;
            }
            uc_ctl_remove_cache(Uc, TargetChunk2MbVa, TargetChunk2MbVa + 0x200000ULL);
            if (ShouldNotifyWhp) {
                std::vector<KevlarBackend::WhpPageOverrideItem> Batch;
                Batch.reserve(Resolved.size());
                for (const auto& P : Resolved) {
                    Batch.push_back({ P.Va, P.Present, P.HostPage, P.Perms });
                }
                KevlarBackend::NotifyWhpPageOverridesBatch(Batch.data(), Batch.size());
            }
        }
    }
}

} // namespace detail

using namespace GuestPageTables::detail;

uint64_t AllocateDirectoryTableBaseForPid(uint64_t Pid) {
    if (Pid == 0 || Pid == 4ULL)
        return 0x1AD002ULL;
    if (Pid == 0x400ULL)
        return 0x2AD000ULL;
    std::lock_guard<std::mutex> Lock(gPtMutex);
    auto It = gPidToCr3.find(Pid);
    if (It != gPidToCr3.end())
        return It->second;
    uint64_t Assigned = gNextProcessCr3Pa;
    gNextProcessCr3Pa += 0x1000ULL;
    gPidToCr3[Pid] = Assigned;
    return Assigned;
}

void EnsureHierarchyForProcess(uint64_t Cr3, uint64_t OwnerProcUc) {
    uint64_t Cr3Phys = (Cr3 & kPtePfnMask) ? (Cr3 & kPtePfnMask) : 0x1AD000ULL;
    if (!OwnerProcUc)
        OwnerProcUc = (Cr3Phys == 0x1AD000ULL) ? EPROCESS_BASE_UC : ProcessVmManager::GetCurrentProcessSpaceUc();

    const uint64_t CurTopoEpoch = gMappingTopologyEpoch.load(std::memory_order_acquire);
    uint64_t LowPhysEnd = 0, HighPhysEnd = 0;
    ProcessVmManager::GetAllocatedPhysRanges(LowPhysEnd, HighPhysEnd);
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        auto It = gHierarchies.find(Cr3Phys);
        if (It != gHierarchies.end() && It->second.Pml4Host &&
            It->second.LastEnsuredTopologyEpoch == CurTopoEpoch &&
            It->second.LastEnsuredPhysLowEnd == LowPhysEnd &&
            It->second.LastEnsuredPhysHighEnd == HighPhysEnd &&
            (OwnerProcUc == EPROCESS_BASE_UC || It->second.OwnerProcUc == OwnerProcUc)) {
            return;
        }
    }

    std::vector<detail::RawVaRange> Ranges;
    detail::CollectMappedVaRangesOutsideLock(OwnerProcUc, Ranges);

    std::lock_guard<std::mutex> Lock(gPtMutex);
    ProcessHierarchy& H = detail::EnsureProcessRootLocked(Cr3Phys, OwnerProcUc);
    if (!H.Pml4Host)
        return;

    for (const auto& R : Ranges) {
        if (R.Size == 0) continue;
        uint64_t End = R.Base + R.Size;
        if (End < R.Base) continue;
        uint64_t Chunk = R.Base & ~0x1FFFFFULL;
        uint64_t LastChunk = (End - 1ULL) & ~0x1FFFFFULL;
        for (uint64_t Cur = Chunk; ; Cur += 0x200000ULL) {
            detail::EnsurePtFor2MbChunkLocked(H, Cur);
            if (Cur == LastChunk) break;
        }
    }
    detail::EnsurePfnDatabaseChunksLocked(H, LowPhysEnd, HighPhysEnd);
    H.LastEnsuredTopologyEpoch = CurTopoEpoch;
    H.LastEnsuredPhysLowEnd = LowPhysEnd;
    H.LastEnsuredPhysHighEnd = HighPhysEnd;
}

void SyncForPhysicalSpan(uint64_t PhysAddr, uint64_t SpanBytes) {
    const uint64_t StartPa = PhysAddr & ~0xFFFULL;
    const uint64_t AlignedSpan = PAGE_ALIGN_UP((PhysAddr - StartPa) + (SpanBytes ? SpanBytes : 0x1000ULL));
    if (AlignedSpan == 0 || StartPa >= (1ULL << 48))
        return;

    uint64_t ActiveOwner = EPROCESS_BASE_UC;
    uint64_t ActiveCr3Pa = ReadActiveCr3ForEngine(nullptr, ActiveOwner);

    bool NeedActiveEnsure = false;
    uint64_t SpecificCr3ToEnsure = 0;
    uint64_t SpecificOwner = 0;
    {
        std::lock_guard<std::mutex> Lock(gPtMutex);
        if (!gHierarchies.count(0x1AD000ULL) || !gHierarchies.count(ActiveCr3Pa)) {
            NeedActiveEnsure = true;
        }
        for (uint64_t Off = 0; Off < AlignedSpan; Off += 0x1000ULL) {
            uint64_t Pa = StartPa + Off;
            if (Pa == 0x1AD000ULL || Pa == ActiveCr3Pa || gDirectoryTablePages.count(Pa)) {
                NeedActiveEnsure = true;
            }
            auto HIt = gHierarchies.find(Pa);
            if (HIt != gHierarchies.end()) {
                SpecificCr3ToEnsure = Pa;
                SpecificOwner = HIt->second.OwnerProcUc;
            }
        }
    }

    if (NeedActiveEnsure) {
        EnsureHierarchyForProcess(0x1AD002ULL, EPROCESS_BASE_UC);
        if (ActiveCr3Pa != 0x1AD000ULL) {
            EnsureHierarchyForProcess(ActiveCr3Pa, ActiveOwner);
        }
    }
    if (SpecificCr3ToEnsure && SpecificCr3ToEnsure != 0x1AD000ULL && SpecificCr3ToEnsure != ActiveCr3Pa) {
        EnsureHierarchyForProcess(SpecificCr3ToEnsure, SpecificOwner);
    }

    std::lock_guard<std::mutex> Lock(gPtMutex);
    for (uint64_t Off = 0; Off < AlignedSpan; Off += 0x1000ULL) {
        uint64_t Pa = StartPa + Off;
        auto PtIt = gPtFrames.find(Pa);
        if (PtIt != gPtFrames.end() && !PtIt->second.Populated) {
            PopulatePtFrameRangeLocked(PtIt->second, PtIt->second.ChunkVaBase, PtIt->second.ChunkVaBase + 0x200000ULL);
        }
    }
}

void NotifyVaRangeChanged(uint64_t StartVa, uint64_t EndVa) {
    if (EndVa <= StartVa || IsSelfRefVa(StartVa) || IsPfnDatabaseVa(StartVa))
        return;
    gMappingTopologyEpoch.fetch_add(1, std::memory_order_acq_rel);
    const uint64_t LoPage = StartVa & ~0xFFFULL;
    const uint64_t HiPage = PAGE_ALIGN_UP(EndVa);
    const uint64_t HiLast = (HiPage > LoPage) ? (HiPage - 1ULL) : LoPage;
    if (gHasAnyCr3Overrides.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        bool ErasedAny = false;
        bool ErasedDir = false;
        for (auto& [Scope, OvMap] : gCr3PteOverrides) {
            (void)Scope;
            for (auto It = OvMap.lower_bound(LoPage); It != OvMap.end() && It->first <= HiLast; ) {
                It = OvMap.erase(It);
                ErasedAny = true;
            }
        }
        for (auto& [Scope, Blocked2Mb] : gCr3Blocked2MbChunks) {
            (void)Scope;
            for (auto It = Blocked2Mb.begin(); It != Blocked2Mb.end(); ) {
                if (*It <= HiLast && (*It + 0x1FFFFFULL) >= LoPage) {
                    It = Blocked2Mb.erase(It);
                    ErasedAny = true;
                    ErasedDir = true;
                } else {
                    ++It;
                }
            }
        }
        for (auto& [Scope, Huge1Gb] : gCr3Huge1GbOverrides) {
            (void)Scope;
            for (auto It = Huge1Gb.begin(); It != Huge1Gb.end(); ) {
                if (It->first <= HiLast && (It->first + 0x3FFFFFFFULL) >= LoPage) {
                    It = Huge1Gb.erase(It);
                    ErasedAny = true;
                    ErasedDir = true;
                } else {
                    ++It;
                }
            }
        }
        for (auto& [Scope, Blocked512Gb] : gCr3Blocked512GbSlots) {
            (void)Scope;
            for (auto It = Blocked512Gb.begin(); It != Blocked512Gb.end(); ) {
                if (*It <= HiLast && (*It + 0x7FFFFFFFFFULL) >= LoPage) {
                    It = Blocked512Gb.erase(It);
                    ErasedAny = true;
                    ErasedDir = true;
                } else {
                    ++It;
                }
            }
        }
        if (ErasedDir) gHugeDirOverrideEpoch++;
        if (ErasedAny) gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
    }
    const uint64_t LoChunk = (StartVa & ~0x1FFFFFULL) >> 21;
    const uint64_t HiChunk = ((EndVa - 1ULL) & ~0x1FFFFFULL) >> 21;

    std::lock_guard<std::mutex> Lock(gPtMutex);
    if (gHierarchies.empty())
        return;

    if (StartVa >= 0xFFFF800000000000ULL) {
        for (uint64_t C = LoChunk; C <= HiChunk; ++C) {
            auto KIt = gSharedKernelChunkPts.find(C);
            if (KIt == gSharedKernelChunkPts.end()) continue;
            auto FIt = gPtFrames.find(KIt->second);
            if (FIt != gPtFrames.end() && FIt->second.Populated) {
                PopulatePtFrameRangeLocked(FIt->second, StartVa, EndVa);
            }
        }
        return;
    }

    for (auto& [Cr3Pa, H] : gHierarchies) {
        (void)Cr3Pa;
        for (uint64_t C = LoChunk; C <= HiChunk; ++C) {
            auto UIt = H.ChunkToPtPa.find(C);
            if (UIt == H.ChunkToPtPa.end()) continue;
            auto FIt = gPtFrames.find(UIt->second);
            if (FIt != gPtFrames.end() && FIt->second.Populated) {
                PopulatePtFrameRangeLocked(FIt->second, StartVa, EndVa);
            }
        }
    }
}

void* ResolveSelfRefVa(uc_engine* Uc, uint64_t SelfVa) {
    if (!IsSelfRefVa(SelfVa))
        return nullptr;

    uint64_t OwnerProcUc = EPROCESS_BASE_UC;
    uint64_t Cr3Phys = ReadActiveCr3ForEngine(Uc, OwnerProcUc);
    EnsureHierarchyForProcess(Cr3Phys, OwnerProcUc);

    const uint32_t Indices[4] = {
        (uint32_t)((SelfVa >> 39) & 0x1FFULL),
        (uint32_t)((SelfVa >> 30) & 0x1FFULL),
        (uint32_t)((SelfVa >> 21) & 0x1FFULL),
        (uint32_t)((SelfVa >> 12) & 0x1FFULL)
    };

    std::lock_guard<std::mutex> Lock(gPtMutex);
    uint64_t CurTablePa = Cr3Phys;
    for (int Level = 0; Level < 4; ++Level) {
        const auto* TableHost = (const uint64_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(CurTablePa);
        if (!TableHost && ProcessVmManager::IsPhysicalAddressInRam(CurTablePa)) {
            TableHost = (const uint64_t*)ProcessVmManager::EnsureSpecificPhysicalPage(CurTablePa);
        }
        if (!TableHost)
            return nullptr;
        uint64_t Entry = TableHost[Indices[Level]];
        if ((Entry & 1ULL) == 0)
            return nullptr;
        // Reject invalid PML4E.PS=1 (bit 7 is reserved on x86-64 4-level PML4Es).
        if (Level == 1 && Indices[1] != (uint32_t)kSelfRefPml4Index && (Entry & kPml4eRsvdPsBit) != 0)
            return nullptr;
        if (Level == 2 && Indices[1] == (uint32_t)kSelfRefPml4Index && Indices[2] != (uint32_t)kSelfRefPml4Index && (Entry & kPml4eRsvdPsBit) != 0)
            return nullptr;
        if (Level == 3 && Indices[2] == (uint32_t)kSelfRefPml4Index && Indices[3] != (uint32_t)kSelfRefPml4Index && (Entry & kPml4eRsvdPsBit) != 0)
            return nullptr;
        // If walking [MmPteBase/MmPdeBase + ...] into a 1 GB huge page (PDPTE.PS=1), no PD/PT exists.
        if (Level == 2 && Indices[1] != (uint32_t)kSelfRefPml4Index && (Entry & kHugePdptePsBit) != 0)
            return nullptr;
        if (Level == 3 && Indices[1] == (uint32_t)kSelfRefPml4Index && Indices[2] != (uint32_t)kSelfRefPml4Index && (Entry & kHugePdptePsBit) != 0)
            return nullptr;
        CurTablePa = Entry & kPtePfnMask;
    }

    auto PtIt = gPtFrames.find(CurTablePa);
    if (PtIt != gPtFrames.end() && (!PtIt->second.Populated || IsPfnDatabaseVa(PtIt->second.ChunkVaBase))) {
        PopulatePtFrameRangeLocked(PtIt->second, PtIt->second.ChunkVaBase, PtIt->second.ChunkVaBase + 0x200000ULL);
    }

    auto* FinalHostPage = (uint8_t*)ProcessVmManager::LookupRegisteredPhysPageHostNoSync(CurTablePa);
    if (!FinalHostPage && ProcessVmManager::IsPhysicalAddressInRam(CurTablePa)) {
        FinalHostPage = (uint8_t*)ProcessVmManager::EnsureSpecificPhysicalPage(CurTablePa);
    }
    if (!FinalHostPage)
        return nullptr;
    return FinalHostPage + (SelfVa & 0xFFFULL);
}

bool TryMapSelfRefPageOnEngine(uc_engine* Uc, uint64_t SelfVa) {
    if (!Uc || !IsSelfRefVa(SelfVa))
        return false;
    const uint64_t PageVa = SelfVa & ~0xFFFULL;
    void* HostPage = ResolveSelfRefVa(Uc, PageVa);
    if (!HostPage)
        return false;

    {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_mem_unmap(Uc, PageVa, 0x1000ULL);
        if (uc_mem_map_ptr(Uc, PageVa, 0x1000ULL, UC_PROT_READ | UC_PROT_WRITE, HostPage) != UC_ERR_OK)
            return false;
    }
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        gEngineSelfRefPages[Uc].insert(PageVa);
    }
    return true;
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> SGuard(gSelfRefMapLock);
        gEngineSelfRefPages.clear();
        gCr3PteOverrides.clear();
        gCr3Blocked2MbChunks.clear();
        gCr3Huge1GbOverrides.clear();
        gCr3Blocked512GbSlots.clear();
        gEngineAppliedOverrides.clear();
        gEngineAppliedHugeDirEpoch.clear();
        gHugeDirOverrideEpoch = 0;
        gHasAnyCr3Overrides.store(false, std::memory_order_release);
        gCr3OverrideEpoch.fetch_add(1, std::memory_order_acq_rel);
        gPendingWriteThrough.clear();
        gHasPendingWriteThrough.store(false, std::memory_order_release);
    }
    std::lock_guard<std::mutex> Lock(gPtMutex);
    gPidToCr3.clear();
    gNextProcessCr3Pa = 0x2AE000ULL;
    gSharedKernelPdpts.clear();
    gSharedKernelChunkPts.clear();
    gHierarchies.clear();
    gDirectoryTablePages.clear();
    gPtFrames.clear();
    gMappingTopologyEpoch.fetch_add(1, std::memory_order_acq_rel);
    ResetPfnDatabaseLocked();
}

} // namespace GuestPageTables
