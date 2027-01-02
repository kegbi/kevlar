#pragma once

#include "core/exec/whp_dynload.h"
#include "core/exec/whp_nested_npt.h"
#include "core/exec/whp_nested_svm.h"
#include "core/exec/whp_page_tables.h"
#include "core/memory/dirty_page_tracker.h"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <shared_mutex>
#include <string>

namespace KevlarBackend {

inline constexpr uint32_t kWhpMaxSharedVps = 16u;

class WhpSharedPartition {
public:
    static WhpSharedPartition& Instance();

    WhpSharedPartition(const WhpSharedPartition&) = delete;
    WhpSharedPartition& operator=(const WhpSharedPartition&) = delete;

    bool EnsureInitialized(std::string* OutErr = nullptr);
    void Shutdown();
    bool IsInitialized() const noexcept;

    bool AcquireVp(uint32_t& OutVpIndex, bool PreferVp0 = false);
    void ReleaseVp(uint32_t VpIndex);

    void CancelVp(uint32_t VpIndex);
    void CancelAllVps();

    bool SyncRegions(bool* OutPtesInvalidated = nullptr);
    void NotifyMemoryLayoutChanged();
    void NotifyPageOverride(uint64_t PageVa, bool Present, void* HostPage, uint32_t UcPerms);
    void NotifyRangeUnmap(uint64_t StartVa, uint64_t Size);
    void NotifyPageOverridesBatch(const WhpPageOverrideItem* Items, size_t Count);
    uint64_t GetTlbEpoch() const noexcept { return TlbEpoch_.load(std::memory_order_acquire); }
    void BumpTlbEpoch() noexcept { TlbEpoch_.fetch_add(1, std::memory_order_acq_rel); }
    uint64_t QueryAndSyncDirtyPages(KevlarMem::DirtyPageTracker& Tracker);
    void ClearDirtyBitmaps();

    const WhpDynLoad::WhpApi& GetApi() const noexcept { return Api_; }
    WHV_PARTITION_HANDLE GetPartition() const noexcept { return Part_; }
    WhpGpaPageTableManager& GetPtMgr() noexcept { return PtMgr_; }
    const WhpGpaPageTableManager& GetPtMgr() const noexcept { return PtMgr_; }
    WhpNestedSvmManager& GetNestedSvm() noexcept { return NestedSvm_; }
    const WhpNestedSvmManager& GetNestedSvm() const noexcept { return NestedSvm_; }
    WhpNestedNptManager& GetNestedNpt() noexcept { return NestedNpt_; }
    const WhpNestedNptManager& GetNestedNpt() const noexcept { return NestedNpt_; }
    bool IsNestedSvmActive() const noexcept { return NestedSvmActive_; }
    bool IsNestedNptActive() const noexcept { return NestedNptActive_; }
    void SyncNestedNptHooks();
    bool EnsureVpColdInitialized(uint32_t VpIndex);
    uint32_t GetVpCount() const noexcept { return VpCount_; }
    bool UseHwDirtyTracking() const noexcept { return UseHwDirtyTracking_; }
    bool EnableRxDirtyFallback() const noexcept { return EnableRxDirtyFallback_; }
    bool SupportsVpStateXsave() const noexcept { return SupportsVpStateXsave_; }
    bool SupportsLegacyXsave() const noexcept { return SupportsLegacyXsave_; }
    bool SupportsRdtscExit() const noexcept { return SupportsRdtscExit_; }
    bool SupportsLbr() const noexcept { return SupportsLbr_; }

private:
    WhpSharedPartition() = default;
    ~WhpSharedPartition();

    bool ConfigureAndCreateVps(
        const WhpDynLoad::WhpProbeResult& ProbeRes,
        uint32_t RequestedVps,
        std::string& OutErr,
        bool EnableMsrActionList = true,
        bool EnablePerfmonLbr = true,
        bool EnableNestedSvm = false,
        bool AllowNestedFallback = false);

    mutable std::shared_mutex PartLock_;
    std::mutex VpLock_;
    WhpDynLoad::WhpApi Api_{};
    WHV_PARTITION_HANDLE Part_ = nullptr;
    uint32_t VpCount_ = 0;
    uint32_t VpCreatedMask_ = 0;
    uint32_t VpInUseMask_ = 0;
    bool Initialized_ = false;
    bool UseHwDirtyTracking_ = false;
    bool EnableRxDirtyFallback_ = false;
    bool SupportsVpStateXsave_ = false;
    bool SupportsLegacyXsave_ = false;
    bool SupportsRdtscExit_ = false;
    bool SupportsLbr_ = false;
    bool NestedSvmActive_ = false;
    bool NestedNptActive_ = false;
    std::atomic<bool> NptHooksSynced_{ false };
    std::atomic<uint64_t> TlbEpoch_{ 0 };
    WhpGpaPageTableManager PtMgr_;
    WhpNestedSvmManager NestedSvm_;
    WhpNestedNptManager NestedNpt_;
};

} // namespace KevlarBackend
