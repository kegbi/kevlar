#include "core/exec/whp_nested_npt.h"

#include <Logger/Logger.h>

#include <cstring>

namespace KevlarBackend {
namespace {

inline constexpr uint64_t kNptPageMask   = ~0xFFFULL;
inline constexpr uint64_t kNptAddrMask   = 0x000FFFFFFFFFF000ULL;
inline constexpr uint64_t kNptPresent    = (1ULL << 0);
inline constexpr uint64_t kNptWrite      = (1ULL << 1);
inline constexpr uint64_t kNptUser       = (1ULL << 2);
inline constexpr uint64_t kNptAccessed   = (1ULL << 5);
inline constexpr uint64_t kNptDirty      = (1ULL << 6);
inline constexpr uint64_t kNptLargePage  = (1ULL << 7);
inline constexpr uint64_t kNptNoExecute  = (1ULL << 63);
inline constexpr uint64_t kNptPtrFlags   = kNptPresent | kNptWrite | kNptUser;
inline constexpr uint64_t kNptRwx4kFlags = kNptPresent | kNptWrite | kNptUser | kNptAccessed | kNptDirty;
inline constexpr uint64_t kNptRo4kFlags  = kNptPresent | kNptUser | kNptAccessed | kNptDirty;
inline constexpr uint64_t kNptRwxLarge   = kNptRwx4kFlags | kNptLargePage;
inline constexpr uint64_t kNptMaxGpa     = 512ULL * 1024ULL * 1024ULL * 1024ULL; // 512 GiB

inline constexpr uint64_t kNpfInfoWrite  = (1ULL << 1);
inline constexpr uint64_t kNpfInfoFetch  = (1ULL << 4);

} // namespace

WhpNestedNptManager::~WhpNestedNptManager() {
    if (BaseMem_) {
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
    }
}

bool WhpNestedNptManager::Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part) {
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (BaseMem_) return true;
    if (!Api.MapGpaRange || !Part) return false;

    BaseMem_ = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kWhpNestedNptRegionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!BaseMem_) {
        Logger::Log("{RED}[WHP-NPT] VirtualAlloc(%llu bytes) failed: %lu{RESET}\n",
            (unsigned long long)kWhpNestedNptRegionSize, GetLastError());
        return false;
    }
    std::memset(BaseMem_, 0, kWhpNestedNptRegionSize);

    // Frame 0 = PML4[0] -> Frame 1 (PDPT covering 0..512 GiB with 1 GiB identity pages).
    auto* Pml4 = reinterpret_cast<uint64_t*>(BaseMem_);
    auto* Pdpt = reinterpret_cast<uint64_t*>(BaseMem_ + 0x1000ULL);
    Pml4[0] = (kWhpNestedNptBaseGpa + 0x1000ULL) | kNptPtrFlags;
    for (uint64_t I = 0; I < 512ULL; ++I) {
        Pdpt[I] = (I << 30) | kNptRwxLarge;
    }

    const WHV_MAP_GPA_RANGE_FLAGS Flags =
        WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
    const HRESULT Hr = Api.MapGpaRange(Part, BaseMem_, kWhpNestedNptBaseGpa, kWhpNestedNptRegionSize, Flags);
    if (FAILED(Hr)) {
        Logger::Log("{RED}[WHP-NPT] MapGpaRange(NPT @ 0x%llx) failed: hr=0x%08lX{RESET}\n",
            (unsigned long long)kWhpNestedNptBaseGpa, Hr);
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
        return false;
    }

    NextPtFrame_ = 2;
    NextShadowSlot_ = 0;
    SplitPages_.clear();
    WriteWatchPages_.clear();
    return true;
}

void WhpNestedNptManager::Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part) {
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (BaseMem_) {
        if (Api && Api->UnmapGpaRange && Part) {
            Api->UnmapGpaRange(Part, kWhpNestedNptBaseGpa, kWhpNestedNptRegionSize);
        }
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
    }
    NextPtFrame_ = 2;
    NextShadowSlot_ = 0;
    SplitPages_.clear();
    WriteWatchPages_.clear();
}

uint64_t WhpNestedNptManager::AllocPtFrameLocked() {
    if (!BaseMem_ || NextPtFrame_ >= kWhpNestedNptMaxFrames) return 0;
    const uint64_t FrameIdx = NextPtFrame_++;
    const uint64_t Off = FrameIdx * 0x1000ULL;
    std::memset(BaseMem_ + Off, 0, 0x1000ULL);
    return kWhpNestedNptBaseGpa + Off;
}

uint64_t* WhpNestedNptManager::PtFramePtrLocked(uint64_t FrameGpa) const noexcept {
    if (!BaseMem_ || FrameGpa < kWhpNestedNptBaseGpa || FrameGpa >= kWhpNestedNptBaseGpa + kWhpNestedNptPtBytes) {
        return nullptr;
    }
    return reinterpret_cast<uint64_t*>(BaseMem_ + (FrameGpa - kWhpNestedNptBaseGpa));
}

uint64_t* WhpNestedNptManager::SplitTo4kPteLocked(uint64_t PageGpa) {
    if (!BaseMem_ || PageGpa >= kNptMaxGpa) return nullptr;
    auto* Pdpt = PtFramePtrLocked(kWhpNestedNptBaseGpa + 0x1000ULL);
    if (!Pdpt) return nullptr;

    const size_t I3 = static_cast<size_t>((PageGpa >> 30) & 0x1FFULL);
    uint64_t PdptEnt = Pdpt[I3];
    if ((PdptEnt & kNptLargePage) != 0) {
        const uint64_t PdGpa = AllocPtFrameLocked();
        if (!PdGpa) return nullptr;
        uint64_t* Pd = PtFramePtrLocked(PdGpa);
        const uint64_t Base1G = static_cast<uint64_t>(I3) << 30;
        for (uint64_t J = 0; J < 512ULL; ++J) {
            Pd[J] = (Base1G + (J << 21)) | kNptRwxLarge;
        }
        PdptEnt = PdGpa | kNptPtrFlags;
        Pdpt[I3] = PdptEnt;
    }

    uint64_t* Pd = PtFramePtrLocked(PdptEnt & kNptAddrMask);
    if (!Pd) return nullptr;

    const size_t I2 = static_cast<size_t>((PageGpa >> 21) & 0x1FFULL);
    uint64_t PdEnt = Pd[I2];
    if ((PdEnt & kNptLargePage) != 0) {
        const uint64_t PtGpa = AllocPtFrameLocked();
        if (!PtGpa) return nullptr;
        uint64_t* Pt = PtFramePtrLocked(PtGpa);
        const uint64_t Base2M = PageGpa & ~((1ULL << 21) - 1ULL);
        for (uint64_t K = 0; K < 512ULL; ++K) {
            Pt[K] = (Base2M + (K << 12)) | kNptRwx4kFlags;
        }
        PdEnt = PtGpa | kNptPtrFlags;
        Pd[I2] = PdEnt;
    }

    uint64_t* Pt = PtFramePtrLocked(PdEnt & kNptAddrMask);
    if (!Pt) return nullptr;

    const size_t I1 = static_cast<size_t>((PageGpa >> 12) & 0x1FFULL);
    return &Pt[I1];
}

uint64_t WhpNestedNptManager::MakeCleanPteLocked(uint64_t PageGpa, bool NonExec) const noexcept {
    const bool WatchWrite = WriteWatchPages_.count(PageGpa) != 0;
    uint64_t Flags = WatchWrite ? kNptRo4kFlags : kNptRwx4kFlags;
    if (NonExec) Flags |= kNptNoExecute;
    return (PageGpa & kNptPageMask) | Flags;
}

bool WhpNestedNptManager::ArmSplitExecPage(uint64_t TargetGpa, const void* CleanBytes4K, uint8_t*& OutShadowExecHost) {
    OutShadowExecHost = nullptr;
    if (!CleanBytes4K) return false;
    const uint64_t PageGpa = TargetGpa & kNptPageMask;

    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!BaseMem_) return false;
    if (auto It = SplitPages_.find(PageGpa); It != SplitPages_.end()) {
        OutShadowExecHost = It->second.ShadowHost;
        return true;
    }
    if (NextShadowSlot_ >= kWhpNestedNptMaxShadows) {
        Logger::Log("{RED}[WHP-NPT] Shadow exec pool exhausted (max=%llu){RESET}\n",
            (unsigned long long)kWhpNestedNptMaxShadows);
        return false;
    }
    uint64_t* Pte = SplitTo4kPteLocked(PageGpa);
    if (!Pte) return false;

    const uint64_t ShadowOff = kWhpNestedNptShadowOff + (NextShadowSlot_++) * 0x1000ULL;
    uint8_t* ShadowHost = BaseMem_ + ShadowOff;
    const uint64_t ShadowGpa = kWhpNestedNptBaseGpa + ShadowOff;
    std::memcpy(ShadowHost, CleanBytes4K, 0x1000ULL);

    // Start in Clean/NX view: reads execute natively with zero exits and see pristine bytes;
    // instruction fetches trap #NPF (0x400) so L1 swaps to ShadowGpa.
    *Pte = MakeCleanPteLocked(PageGpa, /*NonExec=*/true);
    SplitPages_.emplace(PageGpa, SplitPageEntry{ PageGpa, ShadowGpa, ShadowHost, Pte, false });
    OutShadowExecHost = ShadowHost;
    return true;
}

bool WhpNestedNptManager::ReleaseSplitExecPage(uint64_t TargetGpa) {
    const uint64_t PageGpa = TargetGpa & kNptPageMask;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    auto It = SplitPages_.find(PageGpa);
    if (It == SplitPages_.end()) return false;
    if (It->second.PtePtr) {
        *It->second.PtePtr = MakeCleanPteLocked(PageGpa, /*NonExec=*/false);
    }
    SplitPages_.erase(It);
    return true;
}

bool WhpNestedNptManager::ArmWriteWatchPage(uint64_t TargetGpa) {
    const uint64_t PageGpa = TargetGpa & kNptPageMask;
    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (!BaseMem_) return false;
    uint64_t* Pte = SplitTo4kPteLocked(PageGpa);
    if (!Pte) return false;
    WriteWatchPages_.insert(PageGpa);
    *Pte &= ~kNptWrite;
    return true;
}

bool WhpNestedNptManager::IsWriteWatchPage(uint64_t FaultGpa) const {
    const uint64_t PageGpa = FaultGpa & kNptPageMask;
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    return WriteWatchPages_.count(PageGpa) != 0;
}

NpfAction WhpNestedNptManager::HandleNpf(uint64_t FaultGpa, uint64_t ExitInfo1, SvmVmcb* Vmcb) {
    const uint64_t PageGpa = FaultGpa & kNptPageMask;
    const bool IsFetch = (ExitInfo1 & kNpfInfoFetch) != 0ULL;
    const bool IsWrite = (ExitInfo1 & kNpfInfoWrite) != 0ULL;

    std::unique_lock<std::shared_mutex> Lock(Mu_);
    if (IsFetch) {
        if (auto It = SplitPages_.find(PageGpa); It != SplitPages_.end()) {
            // Flip any other active split-exec page back to Clean/NX so cross-page reads stay pristine.
            for (auto& [OtherGpa, Other] : SplitPages_) {
                if (OtherGpa != PageGpa && Other.InExecView && Other.PtePtr) {
                    *Other.PtePtr = MakeCleanPteLocked(OtherGpa, /*NonExec=*/true);
                    Other.InExecView = false;
                }
            }
            const bool WatchWrite = WriteWatchPages_.count(PageGpa) != 0;
            *It->second.PtePtr = It->second.ShadowGpa | (WatchWrite ? kNptRo4kFlags : kNptRwx4kFlags);
            It->second.InExecView = true;
            if (Vmcb) Vmcb->TlbControl = 1u;
            return NpfAction::ResumedSplitExec;
        }
    }
    if (IsWrite && WriteWatchPages_.count(PageGpa) != 0) {
        return NpfAction::BounceWriteWatch;
    }
    return NpfAction::Unhandled;
}

size_t WhpNestedNptManager::ActiveSplitPageCount() const {
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    return SplitPages_.size();
}

size_t WhpNestedNptManager::WriteWatchPageCount() const {
    std::shared_lock<std::shared_mutex> Lock(Mu_);
    return WriteWatchPages_.size();
}

} // namespace KevlarBackend
