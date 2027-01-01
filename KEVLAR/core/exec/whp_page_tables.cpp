#include "core/exec/whp_page_tables.h"

#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <cstring>
#include <intrin.h>
#include <shared_mutex>
#include <unordered_set>

namespace KevlarBackend {
namespace {

constexpr uint64_t kPageSize = 0x1000ULL;
constexpr uint64_t kPageMask = ~0xFFFULL;
constexpr uint64_t kLargePageSize = 0x200000ULL;
constexpr uint64_t kLargePageMask = ~0x1FFFFFULL;
constexpr uint64_t kPteAddrMask = 0x000FFFFFFFFFF000ULL;
constexpr uint64_t kLargePageAddrMask = 0x000FFFFFFFE00000ULL;
constexpr uint64_t kPtePresent  = (1ULL << 0);
constexpr uint64_t kPteWritable = (1ULL << 1);
constexpr uint64_t kPteUser     = (1ULL << 2);
constexpr uint64_t kPtePs       = (1ULL << 7);
constexpr uint64_t kPteNx       = (1ULL << 63);

inline uint64_t AlignDown4K(uint64_t V) noexcept { return V & kPageMask; }
inline uint64_t AlignUp4K(uint64_t V) noexcept { return (V + 0xFFFULL) & kPageMask; }

inline bool IsUserVa(uint64_t Va) noexcept {
    return Va < 0x0000800000000000ULL;
}

} // namespace

WhpGpaPageTableManager::~WhpGpaPageTableManager() {
    if (PtPool_) {
        VirtualFree(PtPool_, 0, MEM_RELEASE);
        PtPool_ = nullptr;
    }
}

bool WhpGpaPageTableManager::IsSentinelGva(uint64_t Gva) noexcept {
    return Gva >= SENTINEL_BASE_UC && Gva < (SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE);
}

bool WhpGpaPageTableManager::IsSysModGva(uint64_t Gva) noexcept {
    return Gva >= SYSMOD_BASE_UC && Gva < (SYSMOD_BASE_UC + kWhpSysModSpanBytes);
}

bool WhpGpaPageTableManager::IsReadOnlyKusdGva(uint64_t Gva) noexcept {
    return (Gva >= KUSD_BASE_UC && Gva < (KUSD_BASE_UC + kPageSize)) ||
           (Gva >= KUSD_USER_BASE_UC && Gva < (KUSD_USER_BASE_UC + kPageSize));
}

bool WhpGpaPageTableManager::Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part) {
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (PtPool_) return true;
    if (!Api.MapGpaRange || !Part) return false;

    PtPool_ = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kWhpPtPoolSizeBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!PtPool_) {
        Logger::Log("{RED}[WHP-PT] VirtualAlloc(16 MiB PT pool) failed: %lu{RESET}\n", GetLastError());
        return false;
    }
    std::memset(PtPool_, 0, kPageSize); // PML4 at frame 0
    NextPtFrame_ = 1;
    NextGuestGpa_ = kWhpGuestRamBaseGpa;
    LastProtEpoch_ = 0;
    LastEraseEpoch_.store(0, std::memory_order_release);
    LastMutationEpoch_.store(0, std::memory_order_release);

    const WHV_MAP_GPA_RANGE_FLAGS Flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite;
    const HRESULT Hr = Api.MapGpaRange(Part, PtPool_, kWhpPtPoolBaseGpa, kWhpPtPoolSizeBytes, Flags);
    if (FAILED(Hr)) {
        Logger::Log("{RED}[WHP-PT] MapGpaRange(PT pool) failed: hr=0x%08lX{RESET}\n", Hr);
        VirtualFree(PtPool_, 0, MEM_RELEASE);
        PtPool_ = nullptr;
        return false;
    }
    return true;
}

void WhpGpaPageTableManager::Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part) {
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (Api && Api->UnmapGpaRange && Part) {
        for (const auto& [Base, Entry] : ActiveRegions_) {
            (void)Base;
            if (Entry.OwnsGpaRange && Entry.Size > 0) {
                Api->UnmapGpaRange(Part, Entry.GpaBase, Entry.Size);
            }
        }
        if (PtPool_) {
            Api->UnmapGpaRange(Part, kWhpPtPoolBaseGpa, kWhpPtPoolSizeBytes);
        }
    }
    ActiveRegions_.clear();
    HostPtrToGpa_.clear();
    if (PtPool_) {
        VirtualFree(PtPool_, 0, MEM_RELEASE);
        PtPool_ = nullptr;
    }
    NextPtFrame_ = 1;
    NextGuestGpa_ = kWhpGuestRamBaseGpa;
    LastProtEpoch_ = 0;
    LastEraseEpoch_.store(0, std::memory_order_release);
    LastMutationEpoch_.store(0, std::memory_order_release);
}

uint64_t WhpGpaPageTableManager::AllocPtFrame() {
    if (NextPtFrame_ >= MaxPtFrames_) {
        Logger::Log("{RED}[WHP-PT] PT pool exhausted (%llu frames){RESET}\n",
            (unsigned long long)MaxPtFrames_);
        return 0;
    }
    const uint64_t FrameGpa = kWhpPtPoolBaseGpa + NextPtFrame_ * kPageSize;
    std::memset(PtPool_ + NextPtFrame_ * kPageSize, 0, kPageSize);
    ++NextPtFrame_;
    return FrameGpa;
}

uint64_t* WhpGpaPageTableManager::PtFramePtr(uint64_t FrameGpa) const noexcept {
    if (!PtPool_ || FrameGpa < kWhpPtPoolBaseGpa || FrameGpa >= (kWhpPtPoolBaseGpa + kWhpPtPoolSizeBytes))
        return nullptr;
    return reinterpret_cast<uint64_t*>(PtPool_ + (FrameGpa - kWhpPtPoolBaseGpa));
}

bool WhpGpaPageTableManager::SplitLargePdeLocked(uint64_t PageVa) {
    if (!PtPool_) return false;
    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    const size_t I4 = static_cast<size_t>((PageVa >> 39) & 0x1FFULL);
    if (!(Pml4[I4] & kPtePresent)) return true;
    uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
    const size_t I3 = static_cast<size_t>((PageVa >> 30) & 0x1FFULL);
    if (!Pdpt || !(Pdpt[I3] & kPtePresent)) return true;
    uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
    const size_t I2 = static_cast<size_t>((PageVa >> 21) & 0x1FFULL);
    if (!Pd || !(Pd[I2] & kPtePresent) || !(Pd[I2] & kPtePs)) return true;

    const uint64_t OldPde = Pd[I2];
    const uint64_t BaseGpa = OldPde & kLargePageAddrMask;
    const uint64_t PreservedFlags = OldPde & (kPtePresent | kPteWritable | kPteUser | kPteNx);
    const uint64_t NewPtGpa = AllocPtFrame();
    if (!NewPtGpa) return false;
    uint64_t* NewPt = PtFramePtr(NewPtGpa);
    for (uint64_t I = 0; I < 512ULL; ++I) {
        NewPt[I] = (BaseGpa + (I << 12)) | PreservedFlags;
    }
    const bool User = (OldPde & kPteUser) != 0;
    Pd[I2] = NewPtGpa | kPtePresent | kPteWritable | (User ? kPteUser : 0ULL);
    return true;
}

bool WhpGpaPageTableManager::Map2mPde(uint64_t LargeVa, uint64_t LargeGpa, uint32_t UcPerms, bool ForceRo) {
    if (!PtPool_) return false;
    const bool User = IsUserVa(LargeVa);
    const uint64_t DirFlags = kPtePresent | kPteWritable | (User ? kPteUser : 0ULL);

    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    const size_t I4 = static_cast<size_t>((LargeVa >> 39) & 0x1FFULL);
    const size_t I3 = static_cast<size_t>((LargeVa >> 30) & 0x1FFULL);
    const size_t I2 = static_cast<size_t>((LargeVa >> 21) & 0x1FFULL);

    if (!(Pml4[I4] & kPtePresent)) {
        const uint64_t Next = AllocPtFrame();
        if (!Next) return false;
        Pml4[I4] = Next | DirFlags;
    } else if (User) {
        Pml4[I4] |= kPteUser;
    }
    uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
    if (!Pdpt) return false;
    if (!(Pdpt[I3] & kPtePresent)) {
        const uint64_t Next = AllocPtFrame();
        if (!Next) return false;
        Pdpt[I3] = Next | DirFlags;
    } else if (User) {
        Pdpt[I3] |= kPteUser;
    }
    uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
    if (!Pd) return false;

    const bool CanRead = (UcPerms & UC_PROT_READ) != 0 || ForceRo;
    if (!CanRead && (UcPerms & (UC_PROT_WRITE | UC_PROT_EXEC)) == 0) {
        Pd[I2] = 0;
        return true;
    }
    uint64_t Entry = (LargeGpa & kLargePageAddrMask) | kPtePresent | kPtePs;
    if (User) Entry |= kPteUser;
    if (!ForceRo && (UcPerms & UC_PROT_WRITE) != 0) Entry |= kPteWritable;
    if ((UcPerms & UC_PROT_EXEC) == 0) Entry |= kPteNx;
    Pd[I2] = Entry;
    return true;
}

bool WhpGpaPageTableManager::Map4kPte(
    uint64_t PageVa,
    uint64_t PageGpa,
    uint32_t UcPerms,
    bool ForceNonExec,
    bool ForceRo)
{
    if (!PtPool_) return false;
    if (!SplitLargePdeLocked(PageVa)) return false;
    const bool User = IsUserVa(PageVa);
    const uint64_t DirFlags = kPtePresent | kPteWritable | (User ? kPteUser : 0ULL);

    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    const size_t I4 = static_cast<size_t>((PageVa >> 39) & 0x1FFULL);
    const size_t I3 = static_cast<size_t>((PageVa >> 30) & 0x1FFULL);
    const size_t I2 = static_cast<size_t>((PageVa >> 21) & 0x1FFULL);
    const size_t I1 = static_cast<size_t>((PageVa >> 12) & 0x1FFULL);

    if (!(Pml4[I4] & kPtePresent)) {
        const uint64_t Next = AllocPtFrame();
        if (!Next) return false;
        Pml4[I4] = Next | DirFlags;
    } else if (User) {
        Pml4[I4] |= kPteUser;
    }

    uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
    if (!Pdpt) return false;
    if (!(Pdpt[I3] & kPtePresent)) {
        const uint64_t Next = AllocPtFrame();
        if (!Next) return false;
        Pdpt[I3] = Next | DirFlags;
    } else if (User) {
        Pdpt[I3] |= kPteUser;
    }

    uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
    if (!Pd) return false;
    if (!(Pd[I2] & kPtePresent)) {
        const uint64_t Next = AllocPtFrame();
        if (!Next) return false;
        Pd[I2] = Next | DirFlags;
    } else if (User) {
        Pd[I2] |= kPteUser;
    }

    uint64_t* Pt = PtFramePtr(Pd[I2] & kPteAddrMask);
    if (!Pt) return false;

    const bool CanRead = (UcPerms & UC_PROT_READ) != 0 || ForceRo;
    if (!CanRead && (UcPerms & (UC_PROT_WRITE | UC_PROT_EXEC)) == 0) {
        Pt[I1] = 0;
        return true;
    }
    uint64_t Entry = (PageGpa & kPteAddrMask) | kPtePresent;
    if (User) Entry |= kPteUser;
    if (!ForceRo && (UcPerms & UC_PROT_WRITE) != 0) Entry |= kPteWritable;
    // Note: Sentinel/SysMod intercept pages are kept executable in guest PTEs so EPT fetch
    // exits fire cleanly instead of guest #PF before reaching the intercept handler.
    if (ForceNonExec || ((UcPerms & UC_PROT_EXEC) == 0 && !IsSentinelGva(PageVa) && !IsSysModGva(PageVa))) {
        Entry |= kPteNx;
    }
    Pt[I1] = Entry;
    return true;
}

void WhpGpaPageTableManager::Unmap4kPte(uint64_t PageVa) {
    if (!PtPool_) return;
    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    const size_t I4 = static_cast<size_t>((PageVa >> 39) & 0x1FFULL);
    if (!(Pml4[I4] & kPtePresent)) return;
    uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
    const size_t I3 = static_cast<size_t>((PageVa >> 30) & 0x1FFULL);
    if (!Pdpt || !(Pdpt[I3] & kPtePresent)) return;
    uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
    const size_t I2 = static_cast<size_t>((PageVa >> 21) & 0x1FFULL);
    if (!Pd || !(Pd[I2] & kPtePresent)) return;
    if (Pd[I2] & kPtePs) {
        if (!SplitLargePdeLocked(PageVa)) return;
    }
    uint64_t* Pt = PtFramePtr(Pd[I2] & kPteAddrMask);
    const size_t I1 = static_cast<size_t>((PageVa >> 12) & 0x1FFULL);
    if (Pt) Pt[I1] = 0;
}

uint32_t WhpGpaPageTableManager::ComputeGpaFlags(
    uint64_t UcBase,
    uint32_t BasePerms,
    bool UseHwDirtyTracking,
    bool EnableRxDirtyFallback,
    bool& OutInterceptExec,
    bool& OutReadOnly,
    bool& OutTrackDirtyHw)
{
    OutInterceptExec = IsSentinelGva(UcBase) || IsSysModGva(UcBase);
    OutReadOnly = IsReadOnlyKusdGva(UcBase);
    OutTrackDirtyHw = false;

    if (OutInterceptExec) {
        // RW without Execute so instruction fetch triggers EPT MemoryAccess(Execute) exit.
        return WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite;
    }
    if (OutReadOnly) {
        return WHvMapGpaRangeFlagRead;
    }
    uint32_t Flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute;
    if (EnableRxDirtyFallback && (BasePerms & UC_PROT_WRITE) != 0) {
        // Leave Write off until first write fault promotes RX -> RWX and marks dirty.
        return Flags;
    }
    Flags |= WHvMapGpaRangeFlagWrite;
    if (UseHwDirtyTracking) {
        Flags |= WHvMapGpaRangeFlagTrackDirtyPages;
        OutTrackDirtyHw = true;
    }
    return Flags;
}

bool WhpGpaPageTableManager::SyncMappedRegions(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    bool UseHwDirtyTracking,
    bool EnableRxDirtyFallback,
    bool* OutPtesInvalidated)
{
    if (OutPtesInvalidated) *OutPtesInvalidated = false;
    if (!Part || !Api.MapGpaRange) return false;

    // Fast-skip when neither MappedRegions mutations nor erases occurred since last sync.
    const uint64_t CurMutEpoch = UnicornEmu::RegionsMutationEpoch.load(std::memory_order_acquire);
    const uint64_t CurEraseEpoch = UnicornEmu::RegionsEraseEpoch.load(std::memory_order_acquire);
    if (PtPool_ &&
        CurMutEpoch == LastMutationEpoch_.load(std::memory_order_acquire) &&
        CurEraseEpoch == LastEraseEpoch_.load(std::memory_order_acquire)) {
        return true;
    }

    std::vector<MemoryRegion> Snapshot;
    {
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
        Snapshot = UnicornEmu::MappedRegions;
    }

    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!PtPool_) return false;
    UseHwDirtyTracking_ = UseHwDirtyTracking;
    EnableRxDirtyFallback_ = EnableRxDirtyFallback;
    bool Invalidated = false;

    if (CurEraseEpoch != LastEraseEpoch_.load(std::memory_order_acquire)) {
        std::unordered_set<uint64_t> LiveBases;
        LiveBases.reserve(Snapshot.size());
        for (const auto& R : Snapshot) {
            LiveBases.insert(AlignDown4K(R.UcBase));
        }
        for (auto It = ActiveRegions_.begin(); It != ActiveRegions_.end();) {
            if (LiveBases.find(It->first) == LiveBases.end()) {
                const MappedRegionEntry& Old = It->second;
                for (uint64_t Off = 0; Off < Old.Size; Off += kPageSize) {
                    Unmap4kPte(Old.UcBase + Off);
                }
                if (Old.OwnsGpaRange && Api.UnmapGpaRange) {
                    Api.UnmapGpaRange(Part, Old.GpaBase, Old.Size);
                    HostPtrToGpa_.erase(Old.HostPtr);
                }
                Invalidated = true;
                It = ActiveRegions_.erase(It);
            } else {
                ++It;
            }
        }
        LastEraseEpoch_.store(CurEraseEpoch, std::memory_order_release);
    }

    const bool HasProtOverrides = UnicornMem::HasProtectionOverrides();
    const uint64_t CurProtEpoch = UnicornMem::GetProtectionEpoch();
    for (const auto& R : Snapshot) {
        if (!R.HostPtr || R.Size == 0) continue;
        const uint64_t Base = AlignDown4K(R.UcBase);
        const uint64_t Size = AlignUp4K((R.UcBase - Base) + R.Size);
        if (Size == 0) continue;

        auto Existing = ActiveRegions_.find(Base);
        if (Existing != ActiveRegions_.end() &&
            Existing->second.Size == Size &&
            Existing->second.HostPtr == R.HostPtr &&
            Existing->second.BasePerms == R.Perms) {
            continue;
        }
        if (Existing != ActiveRegions_.end()) {
            const MappedRegionEntry& Old = Existing->second;
            for (uint64_t Off = 0; Off < Old.Size; Off += kPageSize) {
                Unmap4kPte(Old.UcBase + Off);
            }
            if (Old.OwnsGpaRange && Api.UnmapGpaRange) {
                Api.UnmapGpaRange(Part, Old.GpaBase, Old.Size);
                HostPtrToGpa_.erase(Old.HostPtr);
            }
            Invalidated = true;
            ActiveRegions_.erase(Existing);
        }

        bool IsInterceptExec = false;
        bool IsReadOnly = false;
        bool TrackDirtyHw = false;
        const uint32_t GpaFlags = ComputeGpaFlags(
            Base, R.Perms, UseHwDirtyTracking, EnableRxDirtyFallback,
            IsInterceptExec, IsReadOnly, TrackDirtyHw);

        uint64_t GpaBase = 0;
        bool OwnsGpa = false;
        auto AliasIt = HostPtrToGpa_.find(R.HostPtr);
        if (AliasIt != HostPtrToGpa_.end() && !IsInterceptExec && !IsReadOnly) {
            GpaBase = AliasIt->second;
        } else {
            if (Size >= kLargePageSize && !IsInterceptExec && !IsReadOnly) {
                NextGuestGpa_ = (NextGuestGpa_ + (kLargePageSize - 1ULL)) & kLargePageMask;
            }
            GpaBase = NextGuestGpa_;
            NextGuestGpa_ += Size + kPageSize; // 4 KB guard gap between GPA ranges
            HRESULT Hr = Api.MapGpaRange(
                Part, R.HostPtr, GpaBase, Size, static_cast<WHV_MAP_GPA_RANGE_FLAGS>(GpaFlags));
            if (FAILED(Hr) && TrackDirtyHw) {
                const uint32_t RetryFlags = GpaFlags & ~static_cast<uint32_t>(WHvMapGpaRangeFlagTrackDirtyPages);
                Hr = Api.MapGpaRange(
                    Part, R.HostPtr, GpaBase, Size, static_cast<WHV_MAP_GPA_RANGE_FLAGS>(RetryFlags));
                TrackDirtyHw = false;
            }
            if (FAILED(Hr)) {
                Logger::Log("{YEL}[WHP-PT] MapGpaRange(%s, va=0x%llx, gpa=0x%llx, sz=0x%llx) failed: hr=0x%08lX{RESET}\n",
                    R.Name.c_str(), (unsigned long long)Base, (unsigned long long)GpaBase,
                    (unsigned long long)Size, Hr);
                continue;
            }
            OwnsGpa = true;
            if (!IsInterceptExec && !IsReadOnly) {
                HostPtrToGpa_[R.HostPtr] = GpaBase;
            }
        }

        for (uint64_t Off = 0; Off < Size; ) {
            const uint64_t PageVa = Base + Off;
            uint32_t UniformPerms = R.Perms;
            if (!IsInterceptExec && !IsReadOnly &&
                (PageVa & (kLargePageSize - 1ULL)) == 0 &&
                ((GpaBase + Off) & (kLargePageSize - 1ULL)) == 0 &&
                (Size - Off) >= kLargePageSize &&
                !IsReadOnlyKusdGva(PageVa) &&
                !(PageVa <= KUSD_BASE_UC && PageVa + kLargePageSize > KUSD_BASE_UC) &&
                !(PageVa <= KUSD_USER_BASE_UC && PageVa + kLargePageSize > KUSD_USER_BASE_UC) &&
                UnicornMem::TryGetUniformRangeProtection(PageVa, kLargePageSize, R.Perms, UniformPerms)) {
                Map2mPde(PageVa, GpaBase + Off, UniformPerms, false);
                Off += kLargePageSize;
                continue;
            }
            const uint32_t PagePerms = HasProtOverrides
                ? UnicornMem::GetPageProtection(PageVa, R.Perms)
                : R.Perms;
            Map4kPte(PageVa, GpaBase + Off, PagePerms, /*ForceNonExec=*/false, IsReadOnly || IsReadOnlyKusdGva(PageVa));
            Off += kPageSize;
        }

        MappedRegionEntry Entry{};
        Entry.UcBase = Base;
        Entry.Size = Size;
        Entry.GpaBase = GpaBase;
        Entry.HostPtr = R.HostPtr;
        Entry.BasePerms = R.Perms;
        Entry.GpaFlags = GpaFlags;
        Entry.IsInterceptExec = IsInterceptExec;
        Entry.IsReadOnly = IsReadOnly;
        Entry.TrackDirtyHw = TrackDirtyHw;
        Entry.OwnsGpaRange = OwnsGpa;
        ActiveRegions_[Base] = Entry;
    }

    LastMutationEpoch_.store(CurMutEpoch, std::memory_order_release);
    if (LastProtEpoch_ == 0) {
        LastProtEpoch_ = CurProtEpoch;
    }
    if (OutPtesInvalidated) *OutPtesInvalidated = Invalidated;
    return true;
}

bool WhpGpaPageTableManager::RefreshProtections() {
    std::vector<UnicornMem::ProtSpan> Spans;
    bool NeedsFullRefresh = false;
    {
        std::unique_lock<std::shared_mutex> Lock(Mu_);
        if (!PtPool_) return false;
        if (!UnicornMem::CollectProtRangesSince(LastProtEpoch_, Spans, NeedsFullRefresh)) {
            return false;
        }
        if (NeedsFullRefresh) {
            for (const auto& [Base, Entry] : ActiveRegions_) {
                (void)Base;
                for (uint64_t Off = 0; Off < Entry.Size; ) {
                    const uint64_t PageVa = Entry.UcBase + Off;
                    uint32_t UniformPerms = Entry.BasePerms;
                    if (!Entry.IsInterceptExec && !Entry.IsReadOnly &&
                        (PageVa & (kLargePageSize - 1ULL)) == 0 &&
                        ((Entry.GpaBase + Off) & (kLargePageSize - 1ULL)) == 0 &&
                        (Entry.Size - Off) >= kLargePageSize &&
                        !IsReadOnlyKusdGva(PageVa) &&
                        !(PageVa <= KUSD_BASE_UC && PageVa + kLargePageSize > KUSD_BASE_UC) &&
                        !(PageVa <= KUSD_USER_BASE_UC && PageVa + kLargePageSize > KUSD_USER_BASE_UC) &&
                        UnicornMem::TryGetUniformRangeProtection(PageVa, kLargePageSize, Entry.BasePerms, UniformPerms)) {
                        Map2mPde(PageVa, Entry.GpaBase + Off, UniformPerms, false);
                        Off += kLargePageSize;
                        continue;
                    }
                    const uint32_t PagePerms = UnicornMem::GetPageProtection(PageVa, Entry.BasePerms);
                    Map4kPte(PageVa, Entry.GpaBase + Off, PagePerms, false, Entry.IsReadOnly || IsReadOnlyKusdGva(PageVa));
                    Off += kPageSize;
                }
            }
            return true;
        }
        bool AnyUpdated = false;
        for (const auto& S : Spans) {
            for (uint64_t PageVa = AlignDown4K(S.Start); PageVa < S.End; PageVa += kPageSize) {
                uint64_t Gpa = 0;
                if (TranslateGvaLocked(PageVa, Gpa)) {
                    Map4kPte(PageVa, Gpa & kPageMask, S.Perms, false, IsReadOnlyKusdGva(PageVa));
                    AnyUpdated = true;
                }
            }
        }
        return AnyUpdated;
    }
}

bool WhpGpaPageTableManager::IsProtectedEmulatorVa(uint64_t PageVa) noexcept {
    const uint64_t P = AlignDown4K(PageVa);
    return P == 0 ||
           P == (EXCEPTION_TRAMPOLINE_UC & kPageMask) ||
           IsSentinelGva(P) ||
           P == CFG_STUB_PAGE_UC ||
           P == GDT_BASE_UC ||
           P == IDT_BASE_UC;
}

bool WhpGpaPageTableManager::ApplyPageOverrideLocked(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    uint64_t PageVa,
    bool Present,
    void* HostPage,
    uint32_t UcPerms)
{
    if (!PtPool_) return false;
    const uint64_t Aligned = AlignDown4K(PageVa);
    if (IsProtectedEmulatorVa(Aligned)) return false;
    if (!Present || !HostPage) {
        Unmap4kPte(Aligned);
        return true;
    }

    const auto* TargetPtr = static_cast<const uint8_t*>(HostPage);
    uint64_t Gpa = 0;
    bool FoundGpa = false;
    for (const auto& [Base, Entry] : ActiveRegions_) {
        (void)Base;
        if (!Entry.HostPtr || Entry.Size == 0) continue;
        const auto* RegStart = static_cast<const uint8_t*>(Entry.HostPtr);
        const auto* RegEnd = RegStart + Entry.Size;
        if (TargetPtr >= RegStart && TargetPtr < RegEnd) {
            Gpa = Entry.GpaBase + static_cast<uint64_t>(TargetPtr - RegStart);
            FoundGpa = true;
            break;
        }
    }

    if (!FoundGpa) {
        if (!Part || !Api.MapGpaRange) return false;
        auto AliasIt = HostPtrToGpa_.find(HostPage);
        if (AliasIt != HostPtrToGpa_.end()) {
            Gpa = AliasIt->second;
            FoundGpa = true;
        } else {
            Gpa = NextGuestGpa_;
            NextGuestGpa_ += 0x2000ULL;
            const WHV_MAP_GPA_RANGE_FLAGS Flags =
                WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
            if (FAILED(Api.MapGpaRange(Part, HostPage, Gpa, kPageSize, Flags))) {
                return false;
            }
            HostPtrToGpa_[HostPage] = Gpa;
            FoundGpa = true;
        }
    }

    if (!FoundGpa) return false;
    return Map4kPte(Aligned, Gpa & kPageMask, UcPerms, false, IsReadOnlyKusdGva(Aligned));
}

bool WhpGpaPageTableManager::ApplyPageOverride(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    uint64_t PageVa,
    bool Present,
    void* HostPage,
    uint32_t UcPerms)
{
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    return ApplyPageOverrideLocked(Api, Part, PageVa, Present, HostPage, UcPerms);
}

bool WhpGpaPageTableManager::ApplyPageOverridesBatch(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    const WhpPageOverrideItem* Items,
    size_t Count)
{
    if (!Items || Count == 0) return false;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!PtPool_) return false;

    // Fast path: 512 contiguous 4 KB pages forming a single 2 MiB-aligned large-page PDE.
    if (Count == 512u && Items[0].Present && Items[0].HostPage &&
        (Items[0].PageVa & (kLargePageSize - 1ULL)) == 0 &&
        !IsProtectedEmulatorVa(Items[0].PageVa) &&
        !IsReadOnlyKusdGva(Items[0].PageVa)) {
        const uint64_t BaseVa = Items[0].PageVa;
        const uint8_t* BaseHost = static_cast<const uint8_t*>(Items[0].HostPage);
        const uint32_t Perms = Items[0].UcPerms;
        bool CanUse2m = true;
        for (size_t I = 1; I < 512u; ++I) {
            const uint64_t Va = BaseVa + (static_cast<uint64_t>(I) << 12);
            if (!Items[I].Present || Items[I].PageVa != Va || Items[I].UcPerms != Perms ||
                static_cast<const uint8_t*>(Items[I].HostPage) != BaseHost + (static_cast<uint64_t>(I) << 12) ||
                IsProtectedEmulatorVa(Va) || IsReadOnlyKusdGva(Va)) {
                CanUse2m = false;
                break;
            }
        }
        if (CanUse2m) {
            uint64_t GpaBase = 0;
            bool FoundGpa = false;
            for (const auto& [Base, Entry] : ActiveRegions_) {
                (void)Base;
                if (!Entry.HostPtr || Entry.Size < kLargePageSize) continue;
                const auto* RegStart = static_cast<const uint8_t*>(Entry.HostPtr);
                const auto* RegEnd = RegStart + Entry.Size;
                if (BaseHost >= RegStart && BaseHost + kLargePageSize <= RegEnd) {
                    const uint64_t Cand = Entry.GpaBase + static_cast<uint64_t>(BaseHost - RegStart);
                    if ((Cand & (kLargePageSize - 1ULL)) == 0) {
                        GpaBase = Cand;
                        FoundGpa = true;
                        break;
                    }
                }
            }
            if (!FoundGpa && Part && Api.MapGpaRange) {
                auto AliasIt = HostPtrToGpa_.find(Items[0].HostPage);
                if (AliasIt != HostPtrToGpa_.end() && (AliasIt->second & (kLargePageSize - 1ULL)) == 0) {
                    GpaBase = AliasIt->second;
                    FoundGpa = true;
                } else {
                    NextGuestGpa_ = (NextGuestGpa_ + (kLargePageSize - 1ULL)) & kLargePageMask;
                    const uint64_t NewGpa = NextGuestGpa_;
                    NextGuestGpa_ += kLargePageSize + kPageSize;
                    const WHV_MAP_GPA_RANGE_FLAGS Flags =
                        WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
                    if (SUCCEEDED(Api.MapGpaRange(Part, Items[0].HostPage, NewGpa, kLargePageSize, Flags))) {
                        HostPtrToGpa_[Items[0].HostPage] = NewGpa;
                        GpaBase = NewGpa;
                        FoundGpa = true;
                    }
                }
            }
            if (FoundGpa) {
                return Map2mPde(BaseVa, GpaBase, Perms, false);
            }
        }
    }

    bool AnyChanged = false;
    for (size_t I = 0; I < Count; ++I) {
        if (ApplyPageOverrideLocked(Api, Part, Items[I].PageVa, Items[I].Present, Items[I].HostPage, Items[I].UcPerms)) {
            AnyChanged = true;
        }
    }
    return AnyChanged;
}

bool WhpGpaPageTableManager::UnmapRange(uint64_t StartVa, uint64_t Size) {
    if (Size == 0) return false;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!PtPool_) return false;
    const uint64_t Lo = AlignDown4K(StartVa);
    const uint64_t HiIncl = (Size - 1ULL <= ~0ULL - Lo) ? (Lo + Size - 1ULL) : ~0ULL;

    auto HasProtInChunk = [](uint64_t CStart, uint64_t CEndIncl) -> bool {
        const uint64_t P0 = EXCEPTION_TRAMPOLINE_UC & kPageMask;
        const uint64_t S0 = SENTINEL_BASE_UC;
        const uint64_t S1 = SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 1ULL;
        if (CStart == 0) return true;
        if (P0 >= CStart && P0 <= CEndIncl) return true;
        if (S0 <= CEndIncl && S1 >= CStart) return true;
        if (CFG_STUB_PAGE_UC >= CStart && CFG_STUB_PAGE_UC <= CEndIncl) return true;
        if (GDT_BASE_UC >= CStart && GDT_BASE_UC <= CEndIncl) return true;
        if (IDT_BASE_UC >= CStart && IDT_BASE_UC <= CEndIncl) return true;
        return false;
    };

    bool AnyChanged = false;
    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    for (uint64_t I4 = 0; I4 < 512ULL; ++I4) {
        if (!(Pml4[I4] & kPtePresent)) continue;
        uint64_t SlotBase = I4 << 39;
        if (I4 >= 256ULL) SlotBase |= 0xFFFF000000000000ULL;
        const uint64_t SlotEnd = SlotBase + 0x7FFFFFFFFFULL;
        if (SlotEnd < Lo || SlotBase > HiIncl) continue;

        uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
        if (!Pdpt) continue;
        for (uint64_t I3 = 0; I3 < 512ULL; ++I3) {
            if (!(Pdpt[I3] & kPtePresent)) continue;
            const uint64_t GbBase = SlotBase + (I3 << 30);
            const uint64_t GbEnd = GbBase + 0x3FFFFFFFULL;
            if (GbEnd < Lo || GbBase > HiIncl) continue;

            uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
            if (!Pd) continue;
            for (uint64_t I2 = 0; I2 < 512ULL; ++I2) {
                if (!(Pd[I2] & kPtePresent)) continue;
                const uint64_t MbBase = GbBase + (I2 << 21);
                const uint64_t MbEnd = MbBase + 0x1FFFFFULL;
                if (MbEnd < Lo || MbBase > HiIncl) continue;

                const bool FullChunk = (MbBase >= Lo && MbEnd <= HiIncl);
                if (FullChunk && !HasProtInChunk(MbBase, MbEnd)) {
                    Pd[I2] = 0;
                    AnyChanged = true;
                    continue;
                }
                if (Pd[I2] & kPtePs) {
                    if (!SplitLargePdeLocked(MbBase)) continue;
                }
                uint64_t* Pt = PtFramePtr(Pd[I2] & kPteAddrMask);
                if (!Pt) continue;
                for (uint64_t I1 = 0; I1 < 512ULL; ++I1) {
                    const uint64_t Pg = MbBase + (I1 << 12);
                    if (Pg < Lo || Pg > HiIncl || IsProtectedEmulatorVa(Pg)) continue;
                    if (Pt[I1] != 0) {
                        Pt[I1] = 0;
                        AnyChanged = true;
                    }
                }
            }
        }
    }
    return AnyChanged;
}

bool WhpGpaPageTableManager::TranslateGvaLocked(uint64_t Gva, uint64_t& OutGpa, uint64_t* OutPte) const {
    if (!PtPool_) return false;
    uint64_t* Pml4 = PtFramePtr(kWhpPtPoolBaseGpa);
    const size_t I4 = static_cast<size_t>((Gva >> 39) & 0x1FFULL);
    if (!(Pml4[I4] & kPtePresent)) return false;
    uint64_t* Pdpt = PtFramePtr(Pml4[I4] & kPteAddrMask);
    const size_t I3 = static_cast<size_t>((Gva >> 30) & 0x1FFULL);
    if (!Pdpt || !(Pdpt[I3] & kPtePresent)) return false;
    uint64_t* Pd = PtFramePtr(Pdpt[I3] & kPteAddrMask);
    const size_t I2 = static_cast<size_t>((Gva >> 21) & 0x1FFULL);
    if (!Pd || !(Pd[I2] & kPtePresent)) return false;
    if (Pd[I2] & kPtePs) {
        if (OutPte) *OutPte = Pd[I2];
        OutGpa = (Pd[I2] & kLargePageAddrMask) | (Gva & (kLargePageSize - 1ULL));
        return true;
    }
    uint64_t* Pt = PtFramePtr(Pd[I2] & kPteAddrMask);
    const size_t I1 = static_cast<size_t>((Gva >> 12) & 0x1FFULL);
    if (!Pt || !(Pt[I1] & kPtePresent)) return false;
    if (OutPte) *OutPte = Pt[I1];
    OutGpa = (Pt[I1] & kPteAddrMask) | (Gva & 0xFFFULL);
    return true;
}

bool WhpGpaPageTableManager::TranslateGva(uint64_t Gva, uint64_t& OutGpa, uint64_t* OutPte) const {
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    return TranslateGvaLocked(Gva, OutGpa, OutPte);
}

bool WhpGpaPageTableManager::UpdatePageProtection(uint64_t PageVa, uint32_t UcPerms) {
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    const uint64_t Aligned = AlignDown4K(PageVa);
    uint64_t Gpa = 0;
    if (!TranslateGvaLocked(Aligned, Gpa)) return false;
    return Map4kPte(Aligned, Gpa & kPageMask, UcPerms, false, IsReadOnlyKusdGva(Aligned));
}

bool WhpGpaPageTableManager::LookupGpaToGva(uint64_t Gpa, uint64_t& OutGva) const {
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    for (const auto& [Base, Entry] : ActiveRegions_) {
        (void)Base;
        if (Gpa >= Entry.GpaBase && Gpa < Entry.GpaBase + Entry.Size) {
            OutGva = Entry.UcBase + (Gpa - Entry.GpaBase);
            return true;
        }
    }
    return false;
}

bool WhpGpaPageTableManager::ReadGuestMemory(uint64_t Gva, void* OutBuf, size_t Size) const {
    if (!OutBuf || Size == 0) return true;
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    auto* Dst = static_cast<uint8_t*>(OutBuf);
    size_t Done = 0;
    while (Done < Size) {
        const uint64_t Cur = Gva + Done;
        uint64_t Base = 0, AllocSize = 0;
        void* Host = nullptr;
        if (UnicornMem::FindAllocation(Cur, Base, Host, AllocSize) && Host && Cur >= Base) {
            const size_t Avail = static_cast<size_t>((Base + AllocSize) - Cur);
            const size_t Chunk = (std::min)(Size - Done, Avail);
            std::memcpy(Dst + Done, static_cast<const uint8_t*>(Host) + (Cur - Base), Chunk);
            Done += Chunk;
            continue;
        }
        bool Found = false;
        for (const auto& [RBase, Entry] : ActiveRegions_) {
            (void)RBase;
            if (Cur >= Entry.UcBase && Cur < Entry.UcBase + Entry.Size && Entry.HostPtr) {
                const size_t Avail = static_cast<size_t>((Entry.UcBase + Entry.Size) - Cur);
                const size_t Chunk = (std::min)(Size - Done, Avail);
                std::memcpy(Dst + Done, static_cast<const uint8_t*>(Entry.HostPtr) + (Cur - Entry.UcBase), Chunk);
                Done += Chunk;
                Found = true;
                break;
            }
        }
        if (!Found) return false;
    }
    return true;
}

bool WhpGpaPageTableManager::WriteGuestMemory(uint64_t Gva, const void* InBuf, size_t Size) const {
    if (!InBuf || Size == 0) return true;
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    const auto* Src = static_cast<const uint8_t*>(InBuf);
    size_t Done = 0;
    while (Done < Size) {
        const uint64_t Cur = Gva + Done;
        uint64_t Base = 0, AllocSize = 0;
        void* Host = nullptr;
        if (UnicornMem::FindAllocation(Cur, Base, Host, AllocSize) && Host && Cur >= Base) {
            const size_t Avail = static_cast<size_t>((Base + AllocSize) - Cur);
            const size_t Chunk = (std::min)(Size - Done, Avail);
            std::memcpy(static_cast<uint8_t*>(Host) + (Cur - Base), Src + Done, Chunk);
            Done += Chunk;
            continue;
        }
        bool Found = false;
        for (const auto& [RBase, Entry] : ActiveRegions_) {
            (void)RBase;
            if (Cur >= Entry.UcBase && Cur < Entry.UcBase + Entry.Size && Entry.HostPtr) {
                const size_t Avail = static_cast<size_t>((Entry.UcBase + Entry.Size) - Cur);
                const size_t Chunk = (std::min)(Size - Done, Avail);
                std::memcpy(static_cast<uint8_t*>(Entry.HostPtr) + (Cur - Entry.UcBase), Src + Done, Chunk);
                Done += Chunk;
                Found = true;
                break;
            }
        }
        if (!Found) return false;
    }
    return true;
}

uint64_t WhpGpaPageTableManager::QueryAndSyncDirtyPages(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    KevlarMem::DirtyPageTracker& Tracker)
{
    if (!Api.QueryGpaRangeDirtyBitmap || !Part) return 0;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    uint64_t TotalMarked = 0;
    for (const auto& [Base, Entry] : ActiveRegions_) {
        (void)Base;
        if (!Entry.TrackDirtyHw || !Entry.OwnsGpaRange || Entry.Size == 0) continue;
        const uint64_t PageCount = Entry.Size / kPageSize;
        const size_t WordCount = static_cast<size_t>((PageCount + 63ULL) / 64ULL);
        DirtyBitmapScratch_.assign(WordCount, 0);
        const HRESULT Hr = Api.QueryGpaRangeDirtyBitmap(
            Part,
            Entry.GpaBase,
            Entry.Size,
            DirtyBitmapScratch_.data(),
            static_cast<UINT32>(WordCount * sizeof(uint64_t)));
        if (FAILED(Hr)) continue;
        for (size_t W = 0; W < WordCount; ++W) {
            uint64_t Bits = DirtyBitmapScratch_[W];
            while (Bits != 0) {
                unsigned long BitIdx = 0;
                _BitScanForward64(&BitIdx, Bits);
                Bits &= (Bits - 1ULL);
                const uint64_t PageIdx = static_cast<uint64_t>(W) * 64ULL + BitIdx;
                if (PageIdx < PageCount) {
                    if (Tracker.MarkDirtyPostWrite(Entry.UcBase + PageIdx * kPageSize)) {
                        ++TotalMarked;
                    }
                }
            }
        }
    }
    return TotalMarked;
}

void WhpGpaPageTableManager::ClearDirtyBitmaps(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part)
{
    if (!Api.QueryGpaRangeDirtyBitmap || !Part) return;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    for (const auto& [Base, Entry] : ActiveRegions_) {
        (void)Base;
        if (!Entry.TrackDirtyHw || !Entry.OwnsGpaRange || Entry.Size == 0) continue;
        const uint64_t PageCount = Entry.Size / kPageSize;
        const size_t WordCount = static_cast<size_t>((PageCount + 63ULL) / 64ULL);
        DirtyBitmapScratch_.assign(WordCount, 0);
        (void)Api.QueryGpaRangeDirtyBitmap(
            Part,
            Entry.GpaBase,
            Entry.Size,
            DirtyBitmapScratch_.data(),
            static_cast<UINT32>(WordCount * sizeof(uint64_t)));
    }
}

bool WhpGpaPageTableManager::HandleRxWriteFault(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    uint64_t Gva,
    uint64_t Gpa,
    KevlarMem::DirtyPageTracker* Tracker)
{
    if (!Api.MapGpaRange || !Part) return false;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!EnableRxDirtyFallback_) return false;
    for (auto& [Base, Entry] : ActiveRegions_) {
        (void)Base;
        if (Gpa < Entry.GpaBase || Gpa >= Entry.GpaBase + Entry.Size) continue;
        if (Entry.IsInterceptExec || Entry.IsReadOnly) return false;
        if ((Entry.GpaFlags & WHvMapGpaRangeFlagWrite) != 0) return false;
        const uint32_t NewFlags = Entry.GpaFlags | WHvMapGpaRangeFlagWrite;
        const HRESULT Hr = Api.MapGpaRange(
            Part, Entry.HostPtr, Entry.GpaBase, Entry.Size, static_cast<WHV_MAP_GPA_RANGE_FLAGS>(NewFlags));
        if (FAILED(Hr)) return false;
        Entry.GpaFlags = NewFlags;
        if (Tracker) {
            const uint64_t PageVa = Gva ? AlignDown4K(Gva) : (Entry.UcBase + AlignDown4K(Gpa - Entry.GpaBase));
            Tracker->MarkDirtyPostWrite(PageVa);
        }
        return true;
    }
    return false;
}

} // namespace KevlarBackend
