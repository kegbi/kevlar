#include "nt_memory_internal.h"
#include <algorithm>
#include <cstring>
#include <malloc.h>

using namespace NtMemoryInternal;

namespace {

bool IsPhysSpanInsideSingleRamRange(uint64_t BasePa, uint64_t AlignedSize) {
    if (AlignedSize == 0 || BasePa > (~0ULL - AlignedSize)) return false;
    uint64_t EndPa = BasePa + AlignedSize;
    for (const auto& R : myRam) {
        if (R.size == 0) break;
        if (BasePa >= R.base && EndPa <= R.base + R.size) return true;
    }
    return false;
}

} // namespace

void* ProcessVmManager::LookupRegisteredPhysPageHostNoSync(uint64_t PhysPagePa) {
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = PhysPageToHost.find(PhysPagePa & ~0xFFFULL);
    return (It != PhysPageToHost.end() && It->second != 0) ? (void*)It->second : nullptr;
}

void* ProcessVmManager::EnsureSpecificPhysicalPage(uint64_t PhysPagePa) {
    PhysPagePa &= ~0xFFFULL;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = PhysPageToHost.find(PhysPagePa);
    if (It != PhysPageToHost.end() && It->second != 0) return (void*)It->second;
    void* Page = _aligned_malloc(0x1000, 0x1000);
    if (!Page) return nullptr;
    memset(Page, 0, 0x1000);
    SyntheticPhysBlocks.push_back(Page);
    PhysPageToHost[PhysPagePa] = (uintptr_t)Page;
    HostPageToPhys[(uintptr_t)Page] = PhysPagePa;
    return Page;
}

uint64_t ProcessVmManager::AllocatePageTablePhysicalPage(void*& OutHostPage) {
    OutHostPage = nullptr;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    while (PhysPageToHost.count(NextPageTablePhysAddr) || !IsPhysicalAddressInRam(NextPageTablePhysAddr)) {
        NextPageTablePhysAddr += 0x1000ULL;
        if (NextPageTablePhysAddr >= 0x0FF00000ULL) NextPageTablePhysAddr = 0x180000000ULL;
    }
    void* Page = _aligned_malloc(0x1000, 0x1000);
    if (!Page) return 0;
    memset(Page, 0, 0x1000);
    uint64_t Pa = NextPageTablePhysAddr;
    NextPageTablePhysAddr += 0x1000ULL;
    SyntheticPhysBlocks.push_back(Page);
    PhysPageToHost[Pa] = (uintptr_t)Page;
    HostPageToPhys[(uintptr_t)Page] = Pa;
    OutHostPage = Page;
    return Pa;
}

void* ProcessVmManager::ResolvePhysAddrToHostPtr(uint64_t PhysAddr) {
    uint64_t PhysPage = PhysAddr & ~0xFFFULL;
    uint64_t PhysOff = PhysAddr & 0xFFFULL;
    GuestPageTables::SyncForPhysicalSpan(PhysPage, 0x1000ULL);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = PhysPageToHost.find(PhysPage);
    return (It != PhysPageToHost.end() && It->second != 0) ? ((uint8_t*)It->second + PhysOff) : nullptr;
}

uint64_t ProcessVmManager::ResolveHostPtrToGuestVa(void* HostPtr, bool RequireKernelSpace) {
    if (!HostPtr) return 0;
    const uintptr_t Target = (uintptr_t)HostPtr;
    {
        std::shared_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
        for (const auto& [UcBase, Info] : UnicornMem::Allocations) {
            if (!Info.HostPtr || Info.Size == 0) continue;
            if (RequireKernelSpace && UcBase < 0xFFFF000000000000ULL) continue;
            uintptr_t HStart = (uintptr_t)Info.HostPtr;
            if (Target >= HStart && Target < HStart + (uintptr_t)Info.Size) {
                return UcBase + (uint64_t)(Target - HStart);
            }
        }
    }
    {
        std::shared_lock<std::shared_mutex> RGuard(UnicornEmu::RegionsLock);
        for (const auto& R : UnicornEmu::MappedRegions) {
            if (!R.HostPtr || R.Size == 0) continue;
            if (RequireKernelSpace && R.UcBase < 0xFFFF000000000000ULL) continue;
            uintptr_t HStart = (uintptr_t)R.HostPtr;
            if (Target >= HStart && Target < HStart + (uintptr_t)R.Size) {
                return R.UcBase + (uint64_t)(Target - HStart);
            }
        }
    }
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    for (const auto& [Base, A] : MdlAliasMap) {
        if (A.Size == 0 || (RequireKernelSpace && A.Base < 0xFFFF000000000000ULL)) continue;
        if (!A.HostPages.empty()) {
            for (size_t Idx = 0; Idx < A.HostPages.size(); ++Idx) {
                uintptr_t HStart = (uintptr_t)A.HostPages[Idx];
                if (HStart && Target >= HStart && Target < HStart + 0x1000u)
                    return A.Base + ((uint64_t)Idx << 12) + (uint64_t)(Target - HStart);
            }
        } else if (A.HostBuf) {
            uintptr_t HStart = (uintptr_t)A.HostBuf;
            if (Target >= HStart && Target < HStart + (uintptr_t)A.Size)
                return A.Base + (uint64_t)(Target - HStart);
        }
    }
    if (!RequireKernelSpace) {
        for (const auto& [Owner, VMap] : ProcVmMap) {
            (void)Owner;
            for (const auto& [Base, E] : VMap) {
                if (!E.HostBuf || !(E.State & MEM_COMMIT) || E.Size == 0) continue;
                uintptr_t HStart = (uintptr_t)E.HostBuf;
                if (Target >= HStart && Target < HStart + (uintptr_t)E.Size) {
                    return E.Base + (uint64_t)(Target - HStart);
                }
            }
        }
    }
    return 0;
}

uint64_t ProcessVmManager::RegisterContiguousHostRange(void* HostPtr, uint64_t Size, uint64_t LowestPa, uint64_t HighestPa, uint64_t BoundaryPa) {
    if (!HostPtr) return 0;
    uintptr_t HostBase = (uintptr_t)HostPtr & ~0xFFFULL;
    uint64_t PageOff = (uint64_t)((uintptr_t)HostPtr & 0xFFFULL);
    uint64_t AlignedSize = PAGE_ALIGN_UP((Size ? Size : 0x1000ULL) + PageOff);
    uint64_t Pages = AlignedSize >> 12;
    if (Pages == 0) Pages = 1;
    if (LowestPa > ~0xFFFULL) return 0;
    uint64_t AlignedLowest = (LowestPa + 0xFFFULL) & ~0xFFFULL;
    uint64_t EffHighest = HighestPa ? HighestPa : ~0ULL;
    if (EffHighest < AlignedLowest || (AlignedSize - 1ULL) > (EffHighest - AlignedLowest)) return 0;
    if (BoundaryPa != 0) {
        if (BoundaryPa < 0x1000ULL || (BoundaryPa & (BoundaryPa - 1ULL)) != 0 || AlignedSize > BoundaryPa)
            return 0;
    }
    auto CrossesBoundary = [&](uint64_t Pa) -> bool {
        return BoundaryPa != 0 && ((Pa & ~(BoundaryPa - 1ULL)) != ((Pa + AlignedSize - 1ULL) & ~(BoundaryPa - 1ULL)));
    };

    uint64_t BasePa = 0;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        auto Existing = HostPageToPhys.find(HostBase);
        if (Existing != HostPageToPhys.end()) {
            uint64_t ExBase = Existing->second;
            bool ValidReuse = (ExBase >= AlignedLowest && ExBase <= EffHighest && (AlignedSize - 1ULL) <= (EffHighest - ExBase) &&
                !CrossesBoundary(ExBase) && IsPhysSpanInsideSingleRamRange(ExBase, AlignedSize));
            for (uint64_t I = 1; ValidReuse && I < Pages; ++I) {
                auto NextH = HostPageToPhys.find(HostBase + (uintptr_t)(I << 12));
                if (NextH == HostPageToPhys.end() || NextH->second != ExBase + (I << 12)) ValidReuse = false;
            }
            if (ValidReuse) return ExBase + PageOff;
            UnregisterPhysRangeLocked((void*)HostBase, AlignedSize);
        }
        auto TryFindInWindow = [&](uint64_t WinStart, uint64_t WinEnd, uint64_t& OutPa) -> bool {
            uint64_t Cand = ((WinStart < AlignedLowest) ? AlignedLowest : WinStart + 0xFFFULL) & ~0xFFFULL;
            while (Cand <= WinEnd && Cand <= EffHighest && (AlignedSize - 1ULL) <= (WinEnd - Cand) && (AlignedSize - 1ULL) <= (EffHighest - Cand)) {
                if (CrossesBoundary(Cand)) {
                    uint64_t NextB = (Cand + BoundaryPa) & ~(BoundaryPa - 1ULL);
                    if (NextB <= Cand) break;
                    Cand = NextB; continue;
                }
                uint64_t ConflictAt = ~0ULL;
                for (uint64_t I = 0; I < Pages; ++I) { if (PhysPageToHost.count(Cand + (I << 12))) { ConflictAt = I; break; } }
                if (ConflictAt == ~0ULL) { OutPa = Cand; return true; }
                Cand += (ConflictAt + 1ULL) << 12;
            }
            return false;
        };
        uint64_t& Cursor = (EffHighest < 0x100000000ULL) ? NextLowContigPhysAddr : NextPhysPageAddr;
        bool Found = false;
        for (const auto& R : myRam) {
            if (R.size == 0) break;
            if (Cursor >= R.base && Cursor < R.base + R.size) {
                if (TryFindInWindow(Cursor, R.base + R.size - 1ULL, BasePa)) { Cursor = BasePa + AlignedSize; Found = true; }
                break;
            }
        }
        for (const auto& R : myRam) {
            if (Found || R.size == 0) break;
            if (R.base > EffHighest || R.base + R.size - 1ULL < AlignedLowest) continue;
            if (TryFindInWindow(R.base, R.base + R.size - 1ULL, BasePa)) {
                if (BasePa >= Cursor) Cursor = BasePa + AlignedSize;
                Found = true;
            }
        }
        if (!Found) return 0;
        for (uint64_t I = 0; I < Pages; ++I) {
            uintptr_t CurHost = HostBase + (uintptr_t)(I << 12);
            uint64_t CurPhys = BasePa + (I << 12);
            HostPageToPhys[CurHost] = CurPhys; PhysPageToHost[CurPhys] = CurHost;
        }
    }
    if (uint64_t GVa = ResolveHostPtrToGuestVa((void*)HostBase, false)) GuestPageTables::NotifyVaRangeChanged(GVa, GVa + AlignedSize);
    return BasePa + PageOff;
}

void ProcessVmManager::UnregisterPhysicalPagesForHostRange(void* HostPtr, uint64_t Size) {
    if (!HostPtr) return;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    UnregisterPhysRangeLocked(HostPtr, Size);
}

bool ProcessVmManager::ResolveOrCreatePhysPages(uint64_t PhysPageBase, uint64_t SpanBytes, std::vector<void*>& OutHostPages) {
    OutHostPages.clear();
    PhysPageBase &= ~0xFFFULL;
    uint64_t AlignedSpan = PAGE_ALIGN_UP(SpanBytes ? SpanBytes : 0x1000ULL);
    uint64_t Pages = AlignedSpan >> 12;
    if (Pages == 0 || AlignedSpan > 0x10000000ULL || PhysPageBase >= (1ULL << 48))
        return false;

    GuestPageTables::SyncForPhysicalSpan(PhysPageBase, AlignedSpan);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    OutHostPages.reserve((size_t)Pages);
    for (uint64_t I = 0; I < Pages; ++I) {
        uint64_t CurPa = PhysPageBase + (I << 12);
        auto It = PhysPageToHost.find(CurPa);
        if (It != PhysPageToHost.end() && It->second != 0) {
            OutHostPages.push_back((void*)It->second);
            continue;
        }
        void* SynthPage = _aligned_malloc(0x1000, 0x1000);
        if (!SynthPage) { OutHostPages.clear(); return false; }
        memset(SynthPage, 0, 0x1000);
        SyntheticPhysBlocks.push_back(SynthPage);
        PhysPageToHost[CurPa] = (uintptr_t)SynthPage;
        HostPageToPhys[(uintptr_t)SynthPage] = CurPa;
        OutHostPages.push_back(SynthPage);
    }
    return true;
}

uint64_t ProcessVmManager::MapAlias(void* HostBuf, uint64_t Size, bool UserMode, uint32_t UcPerms) {
    if (!HostBuf) return 0;
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return 0;

    uint64_t AlignedSize = PAGE_ALIGN_UP(Size ? Size : 0x1000);
    uint64_t AliasVa = 0;
    uint32_t Perms = UcPerms ? UcPerms : UC_PROT_ALL;
    {
        std::unique_lock<std::shared_mutex> PoolGuard(UnicornMem::PoolLock);
        if (UserMode) {
            uint64_t Cand = UnicornMem::NextUsermodeAddr;
            if (Cand < 0x7FFF0000ULL && Cand + AlignedSize > 0x7FFE0000ULL) {
                Cand = 0x7FFF0000ULL;
            }
            if (Cand + AlignedSize >= 0x7FFFFFFEFFFFULL)
                return 0;
            AliasVa = Cand;
            UnicornMem::NextUsermodeAddr = Cand + AlignedSize;
        } else {
            AliasVa = UnicornMem::NextPoolAddr;
            UnicornMem::NextPoolAddr += AlignedSize;
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_err Err = uc_mem_map_ptr(Uc, AliasVa, AlignedSize, Perms, HostBuf);
        if (Err != UC_ERR_OK)
            return 0;
    }

    {
        std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        UnicornEmu::MappedRegions.push_back({ AliasVa, AlignedSize, HostBuf, "IoOrMdlAlias", Perms });
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    if (Perms != UC_PROT_ALL) {
        UnicornMem::SetPageProtection(Uc, AliasVa, AlignedSize, Perms);
    }

    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        MdlAliasMap[AliasVa] = MdlAliasEntry{ AliasVa, AlignedSize, HostBuf, {} };
    }
    GuestPageTables::NotifyVaRangeChanged(AliasVa, AliasVa + AlignedSize);
    return AliasVa;
}

uint64_t ProcessVmManager::MapPagesAlias(const std::vector<void*>& HostPages, bool UserMode, uint32_t UcPerms) {
    if (HostPages.empty() || !HostPages[0]) return 0;
    bool AllContig = true;
    for (size_t I = 1; I < HostPages.size(); ++I) {
        if (!HostPages[I] || (uintptr_t)HostPages[I] != (uintptr_t)HostPages[0] + (I << 12)) {
            AllContig = false;
            break;
        }
    }
    if (AllContig)
        return MapAlias(HostPages[0], (uint64_t)HostPages.size() << 12, UserMode, UcPerms);

    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return 0;

    uint64_t AlignedSize = (uint64_t)HostPages.size() << 12;
    uint64_t AliasVa = 0;
    uint32_t Perms = UcPerms ? UcPerms : UC_PROT_ALL;
    {
        std::unique_lock<std::shared_mutex> PoolGuard(UnicornMem::PoolLock);
        if (UserMode) {
            uint64_t Cand = UnicornMem::NextUsermodeAddr;
            if (Cand < 0x7FFF0000ULL && Cand + AlignedSize > 0x7FFE0000ULL) Cand = 0x7FFF0000ULL;
            if (Cand + AlignedSize >= 0x7FFFFFFEFFFFULL) return 0;
            AliasVa = Cand;
            UnicornMem::NextUsermodeAddr = Cand + AlignedSize;
        } else {
            AliasVa = UnicornMem::NextPoolAddr;
            UnicornMem::NextPoolAddr += AlignedSize;
        }
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (size_t I = 0; I < HostPages.size(); ++I) {
            if (!HostPages[I] || uc_mem_map_ptr(Uc, AliasVa + ((uint64_t)I << 12), 0x1000, Perms, HostPages[I]) != UC_ERR_OK) {
                for (size_t J = 0; J < I; ++J) uc_mem_unmap(Uc, AliasVa + ((uint64_t)J << 12), 0x1000);
                return 0;
            }
        }
    }
    {
        std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (size_t I = 0; I < HostPages.size(); ++I) {
            UnicornEmu::MappedRegions.push_back({ AliasVa + ((uint64_t)I << 12), 0x1000, HostPages[I], "IoOrMdlAliasPage", Perms });
        }
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    if (Perms != UC_PROT_ALL) UnicornMem::SetPageProtection(Uc, AliasVa, AlignedSize, Perms);
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        MdlAliasMap[AliasVa] = MdlAliasEntry{ AliasVa, AlignedSize, nullptr, HostPages };
    }
    GuestPageTables::NotifyVaRangeChanged(AliasVa, AliasVa + AlignedSize);
    return AliasVa;
}

void ProcessVmManager::UnmapAlias(uint64_t AliasBase) {
    if (!AliasBase) return;
    uint64_t AlignedBase = AliasBase & ~0xFFFULL;
    uint64_t Size = 0;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        auto It = MdlAliasMap.find(AlignedBase);
        if (It == MdlAliasMap.end()) {
            for (const auto& Kv : MdlAliasMap) {
                if (AliasBase >= Kv.second.Base && AliasBase < Kv.second.Base + Kv.second.Size) {
                    AlignedBase = Kv.first;
                    Size = Kv.second.Size;
                    break;
                }
            }
            if (!Size) return;
        } else {
            Size = It->second.Size;
        }
        MdlAliasMap.erase(AlignedBase);
    }
    {
        std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        UnicornEmu::MappedRegions.erase(
            std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                [AlignedBase, Size](const MemoryRegion& R) {
                    return R.UcBase >= AlignedBase && R.UcBase < AlignedBase + Size;
                }),
            UnicornEmu::MappedRegions.end());
        UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    UnicornMem::ClearPageProtection(AlignedBase, Size);
    auto UnmapOnEngine = [&](uc_engine* TargetUc) {
        if (!TargetUc || Size == 0) return;
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        if (uc_mem_unmap(TargetUc, AlignedBase, Size) != UC_ERR_OK) {
            for (uint64_t Off = 0; Off < Size; Off += 0x1000ULL)
                uc_mem_unmap(TargetUc, AlignedBase + Off, 0x1000ULL);
        }
    };
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    UnmapOnEngine(Uc);
    if (UnicornEmu::PrimaryEngine && UnicornEmu::PrimaryEngine != Uc && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
        UnmapOnEngine(UnicornEmu::PrimaryEngine);
    }
    GuestPageTables::NotifyVaRangeChanged(AlignedBase, AlignedBase + Size);
}

void ProcessVmManager::ExportPhysicalMappings(std::vector<std::pair<uint64_t, uint64_t>>& OutGuestVaToPhysPage, uint64_t& OutNextPhys, uint64_t& OutNextLowPhys) {
    OutGuestVaToPhysPage.clear();
    std::vector<std::pair<uint64_t, uintptr_t>> Snap;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        OutNextPhys = NextPhysPageAddr;
        OutNextLowPhys = NextLowContigPhysAddr;
        Snap.reserve(PhysPageToHost.size());
        for (const auto& Kv : PhysPageToHost) {
            if (Kv.second != 0) Snap.push_back(Kv);
        }
    }
    for (const auto& [PhysPage, HostPage] : Snap) {
        uint64_t GuestVa = ResolveHostPtrToGuestVa((void*)HostPage, false);
        if (GuestVa != 0) OutGuestVaToPhysPage.emplace_back(GuestVa & ~0xFFFULL, PhysPage & ~0xFFFULL);
    }
}

void ProcessVmManager::ImportPhysicalMappings(const std::vector<std::pair<uint64_t, uint64_t>>& GuestVaToPhysPage, uint64_t NextPhys, uint64_t NextLowPhys) {
    std::vector<std::pair<uintptr_t, uint64_t>> Resolved;
    Resolved.reserve(GuestVaToPhysPage.size());
    for (const auto& [GuestVa, PhysPage] : GuestVaToPhysPage) {
        const uint64_t AlignedVa = GuestVa & ~0xFFFULL;
        void* HostPtr = ResolveVaToHostPtr(AlignedVa);
        if (!HostPtr && AlignedVa < 0x0000800000000000ULL) {
            std::lock_guard<std::mutex> VmLock(VirtualAllocMutex);
            for (const auto& [Owner, VMap] : ProcVmMap) {
                (void)Owner;
                for (const auto& [Base, E] : VMap) {
                    (void)Base;
                    if (E.HostBuf && (E.State & MEM_COMMIT) && AlignedVa >= E.Base && AlignedVa < E.Base + E.Size) {
                        HostPtr = (uint8_t*)E.HostBuf + (AlignedVa - E.Base);
                        break;
                    }
                }
                if (HostPtr) break;
            }
        }
        if (HostPtr) {
            Resolved.emplace_back((uintptr_t)HostPtr & ~0xFFFULL, PhysPage & ~0xFFFULL);
        }
    }
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    HostPageToPhys.clear();
    PhysPageToHost.clear();
    NextPageTablePhysAddr = 0x04000000ULL;
    if (NextPhys >= 0x100000000ULL) NextPhysPageAddr = NextPhys;
    if (NextLowPhys >= 0x1000ULL) NextLowContigPhysAddr = NextLowPhys;
    for (const auto& [HostPage, PhysPage] : Resolved) {
        HostPageToPhys[HostPage] = PhysPage;
        PhysPageToHost[PhysPage] = HostPage;
    }
}

uint64_t ProcessVmManager::GetPhysicalAddressForHostPtr(void* HostPtr) {
    if (!HostPtr) return 0;
    uintptr_t PageBase = (uintptr_t)HostPtr & ~0xFFFULL;
    uint64_t PageOff = (uint64_t)((uintptr_t)HostPtr & 0xFFFULL);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = HostPageToPhys.find(PageBase);
    if (It == HostPageToPhys.end()) {
        while (PhysPageToHost.count(NextPhysPageAddr)) {
            NextPhysPageAddr += 0x1000ULL;
        }
        uint64_t Phys = NextPhysPageAddr;
        NextPhysPageAddr += 0x1000ULL;
        HostPageToPhys[PageBase] = Phys;
        PhysPageToHost[Phys] = PageBase;
        return Phys + PageOff;
    }
    return It->second + PageOff;
}
