#pragma once

#include "core/exec/whp_dynload.h"
#include "core/memory/dirty_page_tracker.h"

#include <atomic>
#include <cstdint>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace KevlarBackend {

inline constexpr uint64_t kWhpPtPoolBaseGpa   = 0x001AD000ULL;
inline constexpr uint64_t kWhpPtPoolSizeBytes = 16ULL * 1024ULL * 1024ULL; // 16 MiB (4096 4 KB PT frames)
inline constexpr uint64_t kWhpGuestRamBaseGpa = 0x04000000ULL;
inline constexpr uint64_t kWhpSysModSpanBytes = 0x80000000ULL;

struct WhpPageOverrideItem {
    uint64_t PageVa = 0;
    bool Present = false;
    void* HostPage = nullptr;
    uint32_t UcPerms = 0;
};

class WhpGpaPageTableManager {
public:
    WhpGpaPageTableManager() = default;
    ~WhpGpaPageTableManager();

    WhpGpaPageTableManager(const WhpGpaPageTableManager&) = delete;
    WhpGpaPageTableManager& operator=(const WhpGpaPageTableManager&) = delete;

    bool Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part);
    void Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part);

    uint64_t GetCr3Gpa() const noexcept { return kWhpPtPoolBaseGpa; }
    bool IsInitialized() const noexcept { return PtPool_ != nullptr; }

    // Synchronizes UnicornEmu::MappedRegions and per-page protection overrides into WHP GPA mappings + 4-level PTs.
    bool SyncMappedRegions(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        bool UseHwDirtyTracking,
        bool EnableRxDirtyFallback = false,
        bool* OutPtesInvalidated = nullptr);

    // Re-applies per-page PTE protection overrides from UnicornMem if protection epoch changed.
    // Returns true if any PTEs were updated.
    bool RefreshProtections();

    // Applies a single-page PTE override (unmap or remap to HostPage) for self-ref PTE write-through.
    bool ApplyPageOverride(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        uint64_t PageVa,
        bool Present,
        void* HostPage,
        uint32_t UcPerms);

    // Applies a batch of PTE overrides under one lock (fast-paths contiguous aligned 2 MiB PDEs).
    bool ApplyPageOverridesBatch(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        const WhpPageOverrideItem* Items,
        size_t Count);

    // Unmaps non-protected emulator pages across [StartVa, StartVa + Size).
    bool UnmapRange(uint64_t StartVa, uint64_t Size);

    bool TranslateGva(uint64_t Gva, uint64_t& OutGpa, uint64_t* OutPte = nullptr) const;
    bool UpdatePageProtection(uint64_t PageVa, uint32_t UcPerms);
    bool LookupGpaToGva(uint64_t Gpa, uint64_t& OutGva) const;

    // Reads/writes guest virtual memory directly through mapped host backing buffers.
    bool ReadGuestMemory(uint64_t Gva, void* OutBuf, size_t Size) const;
    bool WriteGuestMemory(uint64_t Gva, const void* InBuf, size_t Size) const;

    // Queries WHP hardware dirty bitmaps and marks corresponding GVAs in DirtyPageTracker.
    uint64_t QueryAndSyncDirtyPages(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        KevlarMem::DirtyPageTracker& Tracker);

    // Clears existing WHP hardware dirty bitmaps without marking any tracker (used at checkpoint).
    void ClearDirtyBitmaps(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part);

    // Promotes an RX-mapped GPA page to RWX (fallback dirty tracking) and marks it dirty.
    bool HandleRxWriteFault(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        uint64_t Gva,
        uint64_t Gpa,
        KevlarMem::DirtyPageTracker* Tracker);

    static bool IsSentinelGva(uint64_t Gva) noexcept;
    static bool IsSysModGva(uint64_t Gva) noexcept;
    static bool IsReadOnlyKusdGva(uint64_t Gva) noexcept;

private:
    struct MappedRegionEntry {
        uint64_t UcBase = 0;
        uint64_t Size = 0;
        uint64_t GpaBase = 0;
        void* HostPtr = nullptr;
        uint32_t BasePerms = 0;
        uint32_t GpaFlags = 0;
        bool IsInterceptExec = false;
        bool IsReadOnly = false;
        bool TrackDirtyHw = false;
        bool OwnsGpaRange = false;
    };

    uint64_t AllocPtFrame();
    uint64_t* PtFramePtr(uint64_t FrameGpa) const noexcept;
    bool ApplyPageOverrideLocked(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        uint64_t PageVa,
        bool Present,
        void* HostPage,
        uint32_t UcPerms);
    bool TranslateGvaLocked(uint64_t Gva, uint64_t& OutGpa, uint64_t* OutPte = nullptr) const;
    static bool IsProtectedEmulatorVa(uint64_t PageVa) noexcept;
    bool SplitLargePdeLocked(uint64_t PageVa);
    bool Map2mPde(uint64_t LargeVa, uint64_t LargeGpa, uint32_t UcPerms, bool ForceRo = false);
    bool Map4kPte(uint64_t PageVa, uint64_t PageGpa, uint32_t UcPerms, bool ForceNonExec = false, bool ForceRo = false);
    void Unmap4kPte(uint64_t PageVa);
    static uint32_t ComputeGpaFlags(
        uint64_t UcBase,
        uint32_t BasePerms,
        bool UseHwDirtyTracking,
        bool EnableRxDirtyFallback,
        bool& OutInterceptExec,
        bool& OutReadOnly,
        bool& OutTrackDirtyHw);

    mutable std::shared_mutex Mu_;
    uint8_t* PtPool_ = nullptr;
    uint64_t NextPtFrame_ = 1; // Frame 0 is PML4
    uint64_t MaxPtFrames_ = kWhpPtPoolSizeBytes / 0x1000ULL;
    uint64_t NextGuestGpa_ = kWhpGuestRamBaseGpa;
    uint64_t LastProtEpoch_ = 0;
    std::atomic<uint64_t> LastEraseEpoch_{ 0 };
    std::atomic<uint64_t> LastMutationEpoch_{ 0 };
    bool UseHwDirtyTracking_ = false;
    bool EnableRxDirtyFallback_ = false;
    std::unordered_map<uint64_t, MappedRegionEntry> ActiveRegions_;
    std::unordered_map<void*, uint64_t> HostPtrToGpa_;
    std::vector<uint64_t> DirtyBitmapScratch_;
};

} // namespace KevlarBackend
