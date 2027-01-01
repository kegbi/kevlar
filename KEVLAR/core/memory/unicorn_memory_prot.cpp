#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_backend.h"
#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <vector>

namespace UnicornMem {
namespace {

struct ProtRange {
    uint64_t Size = 0;
    uint32_t Perms = UC_PROT_ALL;
    uint64_t Epoch = 0;
};

std::shared_mutex gProtLock;
std::map<uint64_t, ProtRange> gProtRanges;
std::map<uint64_t, ProtRange> gLogicalProtRanges;
std::atomic<uint64_t> gProtEpoch{ 1 };
std::atomic<bool> gHasProtOverrides{ false };

std::vector<uc_engine*> CollectSafeLocalEnginesForProt(uc_engine* CallerUc) {
    std::vector<uc_engine*> Engines;
    if (CallerUc && (CallerUc != UnicornEmu::PrimaryEngine || UnicornEmu::IsPrimaryEngineSafeOnCurrentThread())) {
        Engines.push_back(CallerUc);
    }
    if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
        if (Engines.empty() || Engines.front() != UnicornEmu::PrimaryEngine) {
            Engines.push_back(UnicornEmu::PrimaryEngine);
        }
    }
    return Engines;
}

bool EraseOrTrimProtMapLocked(std::map<uint64_t, ProtRange>& Map, uint64_t Start, uint64_t End) {
    if (Map.empty() || End <= Start)
        return false;
    bool Modified = false;
    auto It = Map.upper_bound(Start);
    if (It != Map.begin())
        --It;
    while (It != Map.end() && It->first < End) {
        uint64_t RStart = It->first;
        uint64_t REnd = RStart + It->second.Size;
        if (REnd <= Start) {
            ++It;
            continue;
        }
        ProtRange Old = It->second;
        It = Map.erase(It);
        Modified = true;
        if (RStart < Start) {
            Map[RStart] = ProtRange{ Start - RStart, Old.Perms, Old.Epoch };
        }
        if (REnd > End) {
            auto Ins = Map.emplace(End, ProtRange{ REnd - End, Old.Perms, Old.Epoch });
            It = Ins.first;
            ++It;
        }
    }
    return Modified;
}

bool EraseOrTrimProtOverlapLocked(uint64_t Start, uint64_t End) {
    return EraseOrTrimProtMapLocked(gProtRanges, Start, End);
}

} // namespace
} // namespace UnicornMem

void UnicornMem::SetPageProtection(uc_engine* CallerUc, uint64_t UcAddr, uint64_t Size, uint32_t Perms) {
    if (Size == 0)
        return;
    uint64_t Start = UcAddr & ~0xFFFULL;
    uint64_t End = PAGE_ALIGN_UP(UcAddr + Size);
    if (End <= Start)
        End = Start + 0x1000ULL;

    {
        std::unique_lock<std::shared_mutex> PLock(gProtLock);
        EraseOrTrimProtOverlapLocked(Start, End);
        uint64_t NewEpoch = gProtEpoch.fetch_add(1, std::memory_order_acq_rel) + 1;
        gProtRanges[Start] = ProtRange{ End - Start, Perms, NewEpoch };
        gHasProtOverrides.store(true, std::memory_order_release);
    }
    {
        std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        bool AnyUpdated = false;
        for (auto& R : UnicornEmu::MappedRegions) {
            if (R.UcBase >= Start && (R.UcBase + R.Size) <= End && R.Perms != Perms) {
                R.Perms = Perms;
                AnyUpdated = true;
            }
        }
        if (AnyUpdated) {
            UnicornEmu::NotifyMappedRegionsMutated();
        }
    }

    auto Engines = CollectSafeLocalEnginesForProt(CallerUc);
    if (!Engines.empty()) {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uc_engine* TargetUc : Engines) {
            if (uc_mem_protect(TargetUc, Start, End - Start, Perms) == UC_ERR_OK) {
                continue;
            }
            uc_mem_region* Regions = nullptr;
            uint32_t Count = 0;
            if (uc_mem_regions(TargetUc, &Regions, &Count) == UC_ERR_OK && Regions) {
                for (uint32_t I = 0; I < Count; ++I) {
                    uint64_t RBegin = Regions[I].begin;
                    uint64_t REnd = Regions[I].end + 1ULL;
                    uint64_t OvStart = (std::max)(Start, RBegin);
                    uint64_t OvEnd = (std::min)(End, REnd);
                    if (OvEnd > OvStart) {
                        uc_mem_protect(TargetUc, OvStart, OvEnd - OvStart, Perms);
                    }
                }
                uc_free(Regions);
            }
        }
    }
    GuestPageTables::NotifyVaRangeChanged(Start, End);
    KevlarBackend::NotifyWhpMemoryLayoutChanged();
}

void UnicornMem::SetLogicalPageProtection(uint64_t UcAddr, uint64_t Size, uint32_t Perms) {
    if (Size == 0)
        return;
    uint64_t Start = UcAddr & ~0xFFFULL;
    uint64_t End = PAGE_ALIGN_UP(UcAddr + Size);
    if (End <= Start)
        End = Start + 0x1000ULL;

    std::unique_lock<std::shared_mutex> PLock(gProtLock);
    EraseOrTrimProtMapLocked(gLogicalProtRanges, Start, End);
    gLogicalProtRanges[Start] = ProtRange{ End - Start, Perms, 0 };
    gHasProtOverrides.store(true, std::memory_order_release);
}

bool UnicornMem::HasProtectionOverrides() {
    return gHasProtOverrides.load(std::memory_order_acquire);
}

bool UnicornMem::TryGetUniformRangeProtection(uint64_t StartVa, uint64_t Size, uint32_t DefaultPerms, uint32_t& OutPerms) {
    if (Size == 0 || !gHasProtOverrides.load(std::memory_order_acquire)) {
        OutPerms = DefaultPerms;
        return true;
    }
    const uint64_t EndVa = StartVa + Size;
    if (EndVa < StartVa) {
        return false;
    }

    auto InspectMap = [&](const std::map<uint64_t, ProtRange>& Map, bool& AnyOverlap, bool& FullUniform, uint32_t& UniformPerms) {
        AnyOverlap = false;
        FullUniform = false;
        UniformPerms = DefaultPerms;
        if (Map.empty()) return;

        auto It = Map.upper_bound(StartVa);
        if (It != Map.begin()) --It;
        uint64_t Covered = StartVa;
        bool HavePerms = false;
        while (It != Map.end() && It->first < EndVa) {
            const uint64_t RStart = It->first;
            const uint64_t REnd = RStart + It->second.Size;
            if (REnd <= StartVa) {
                ++It;
                continue;
            }
            AnyOverlap = true;
            const uint64_t OvStart = (std::max)(StartVa, RStart);
            const uint64_t OvEnd = (std::min)(EndVa, REnd);
            if (!HavePerms) {
                UniformPerms = It->second.Perms;
                HavePerms = true;
                FullUniform = (OvStart == StartVa);
                Covered = OvEnd;
            } else if (It->second.Perms != UniformPerms || OvStart != Covered) {
                FullUniform = false;
                return;
            } else {
                Covered = OvEnd;
            }
            if (Covered >= EndVa) {
                return;
            }
            ++It;
        }
        if (Covered < EndVa) {
            FullUniform = false;
        }
    };

    std::shared_lock<std::shared_mutex> PLock(gProtLock);
    bool ProtOverlap = false, ProtFullUniform = false;
    uint32_t ProtPerms = DefaultPerms;
    InspectMap(gProtRanges, ProtOverlap, ProtFullUniform, ProtPerms);
    if (ProtOverlap) {
        if (ProtFullUniform) {
            OutPerms = ProtPerms;
            return true;
        }
        return false;
    }

    bool LogOverlap = false, LogFullUniform = false;
    uint32_t LogPerms = DefaultPerms;
    InspectMap(gLogicalProtRanges, LogOverlap, LogFullUniform, LogPerms);
    if (!LogOverlap) {
        OutPerms = DefaultPerms;
        return true;
    }
    if (LogFullUniform) {
        OutPerms = LogPerms;
        return true;
    }
    return false;
}

uint32_t UnicornMem::GetPageProtection(uint64_t UcAddr, uint32_t DefaultPerms) {
    if (!gHasProtOverrides.load(std::memory_order_acquire))
        return DefaultPerms;
    std::shared_lock<std::shared_mutex> PLock(gProtLock);
    if (!gProtRanges.empty()) {
        auto It = gProtRanges.upper_bound(UcAddr);
        if (It != gProtRanges.begin()) {
            --It;
            if (UcAddr >= It->first && UcAddr < It->first + It->second.Size) {
                return It->second.Perms;
            }
        }
    }
    if (!gLogicalProtRanges.empty()) {
        auto It = gLogicalProtRanges.upper_bound(UcAddr);
        if (It != gLogicalProtRanges.begin()) {
            --It;
            if (UcAddr >= It->first && UcAddr < It->first + It->second.Size) {
                return It->second.Perms;
            }
        }
    }
    return DefaultPerms;
}

void UnicornMem::ClearPageProtection(uint64_t UcAddr, uint64_t Size, bool NotifyPt) {
    if (Size == 0)
        return;
    if (!gHasProtOverrides.load(std::memory_order_acquire))
        return;
    uint64_t Start = UcAddr & ~0xFFFULL;
    uint64_t End = PAGE_ALIGN_UP(UcAddr + Size);
    bool Modified = false;
    {
        std::unique_lock<std::shared_mutex> PLock(gProtLock);
        const bool Mod1 = EraseOrTrimProtOverlapLocked(Start, End);
        const bool Mod2 = EraseOrTrimProtMapLocked(gLogicalProtRanges, Start, End);
        Modified = Mod1 || Mod2;
        if (gProtRanges.empty() && gLogicalProtRanges.empty()) {
            gHasProtOverrides.store(false, std::memory_order_release);
        }
    }
    if (Modified && NotifyPt) {
        GuestPageTables::NotifyVaRangeChanged(Start, End);
    }
}

void UnicornMem::ResetAllPageProtections() {
    {
        std::unique_lock<std::shared_mutex> PLock(gProtLock);
        gProtRanges.clear();
        gLogicalProtRanges.clear();
        gHasProtOverrides.store(false, std::memory_order_release);
        gProtEpoch.store(1, std::memory_order_release);
    }
    GuestPageTables::ResetAll();
}

uint64_t UnicornMem::GetProtectionEpoch() {
    return gProtEpoch.load(std::memory_order_acquire);
}

bool UnicornMem::CollectProtRangesSince(
    uint64_t& InOutSeenEpoch,
    std::vector<ProtSpan>& OutSpans,
    bool& OutNeedsFullRefresh)
{
    OutSpans.clear();
    OutNeedsFullRefresh = false;
    std::shared_lock<std::shared_mutex> PLock(gProtLock);
    const uint64_t TargetEpoch = gProtEpoch.load(std::memory_order_acquire);
    if (TargetEpoch == InOutSeenEpoch) {
        return false;
    }
    if (InOutSeenEpoch == 0 || TargetEpoch < InOutSeenEpoch) {
        InOutSeenEpoch = TargetEpoch;
        OutNeedsFullRefresh = true;
        return true;
    }
    for (const auto& [Base, Info] : gProtRanges) {
        if (Info.Epoch > InOutSeenEpoch) {
            OutSpans.push_back({ Base, Base + Info.Size, Info.Perms });
        }
    }
    InOutSeenEpoch = TargetEpoch;
    return !OutSpans.empty();
}

bool UnicornMem::SyncEngineProtections(uc_engine* Uc, uint64_t& InOutSeenEpoch, uint64_t CurrentPc) {
    if (!Uc)
        return false;
    struct PendingSpan {
        uint64_t Start;
        uint64_t End;
        uint32_t Perms;
    };
    std::vector<PendingSpan> Spans;
    uint64_t TargetEpoch = 0;
    {
        std::shared_lock<std::shared_mutex> PLock(gProtLock);
        TargetEpoch = gProtEpoch.load(std::memory_order_acquire);
        if (InOutSeenEpoch == TargetEpoch)
            return false;
        for (const auto& [Base, Info] : gProtRanges) {
            if (Info.Epoch > InOutSeenEpoch) {
                Spans.push_back({ Base, Base + Info.Size, Info.Perms });
            }
        }
    }
    InOutSeenEpoch = TargetEpoch;
    if (Spans.empty())
        return false;

    bool CurrentPcLostExec = false;
    bool AnyProtChanged = false;
    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
    uc_mem_region* Regions = nullptr;
    uint32_t Count = 0;
    if (uc_mem_regions(Uc, &Regions, &Count) == UC_ERR_OK && Regions) {
        std::sort(Regions, Regions + Count, [](const uc_mem_region& A, const uc_mem_region& B) {
            return A.begin < B.begin;
        });
        uint32_t RIdx = 0;
        for (const auto& S : Spans) {
            if (CurrentPc >= S.Start && CurrentPc < S.End && (S.Perms & UC_PROT_EXEC) == 0) {
                CurrentPcLostExec = true;
            }
            while (RIdx < Count && (Regions[RIdx].end + 1ULL) <= S.Start) {
                ++RIdx;
            }
            for (uint32_t I = RIdx; I < Count; ++I) {
                uint64_t RBegin = Regions[I].begin;
                if (RBegin >= S.End) break;
                uint64_t REnd = Regions[I].end + 1ULL;
                uint64_t OvStart = (std::max)(S.Start, RBegin);
                uint64_t OvEnd = (std::min)(S.End, REnd);
                if (OvEnd > OvStart && Regions[I].perms != S.Perms) {
                    if (uc_mem_protect(Uc, OvStart, OvEnd - OvStart, S.Perms) == UC_ERR_OK) {
                        AnyProtChanged = true;
                    }
                }
            }
        }
        uc_free(Regions);
    }
    return AnyProtChanged || CurrentPcLostExec;
}

void UnicornMem::ApplyProtectionOverridesToNewEngine(uc_engine* Uc, uint64_t RegionBase, uint64_t RegionSize) {
    if (!Uc || RegionSize == 0 || !gHasProtOverrides.load(std::memory_order_acquire))
        return;
    uint64_t RegionEnd = RegionBase + RegionSize;
    std::shared_lock<std::shared_mutex> PLock(gProtLock);
    if (gProtRanges.empty())
        return;
    auto It = gProtRanges.upper_bound(RegionBase);
    if (It != gProtRanges.begin())
        --It;
    while (It != gProtRanges.end() && It->first < RegionEnd) {
        uint64_t OvStart = (std::max)(RegionBase, It->first);
        uint64_t OvEnd = (std::min)(RegionEnd, It->first + It->second.Size);
        if (OvEnd > OvStart) {
            uc_mem_protect(Uc, OvStart, OvEnd - OvStart, It->second.Perms);
        }
        ++It;
    }
}

void UnicornMem::ApplyAllProtectionOverridesToNewEngine(uc_engine* Uc) {
    if (!Uc || !gHasProtOverrides.load(std::memory_order_acquire))
        return;
    std::vector<ProtSpan> Spans;
    {
        std::shared_lock<std::shared_mutex> PLock(gProtLock);
        if (gProtRanges.empty())
            return;
        Spans.reserve(gProtRanges.size());
        for (const auto& [Base, Info] : gProtRanges) {
            if (Info.Size > 0) {
                Spans.push_back({ Base, Base + Info.Size, Info.Perms });
            }
        }
    }
    if (Spans.empty())
        return;
    std::shared_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
    for (const auto& R : UnicornEmu::MappedRegions) {
        if (R.Size == 0) continue;
        const uint64_t RStart = R.UcBase;
        const uint64_t REnd = RStart + R.Size;
        auto It = std::upper_bound(Spans.begin(), Spans.end(), RStart,
            [](uint64_t Val, const ProtSpan& S) { return Val < S.End; });
        for (; It != Spans.end() && It->Start < REnd; ++It) {
            const uint64_t OvStart = (std::max)(RStart, It->Start);
            const uint64_t OvEnd = (std::min)(REnd, It->End);
            if (OvEnd > OvStart && It->Perms != R.Perms) {
                uc_mem_protect(Uc, OvStart, OvEnd - OvStart, It->Perms);
            }
        }
    }
}
