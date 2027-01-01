#pragma once

#include "core/exec/whp_dynload.h"
#include "core/exec/whp_page_tables.h"
#include "core/memory/dirty_page_tracker.h"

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

    bool SyncRegions();
    uint64_t QueryAndSyncDirtyPages(KevlarMem::DirtyPageTracker& Tracker);
    void ClearDirtyBitmaps();

    const WhpDynLoad::WhpApi& GetApi() const noexcept { return Api_; }
    WHV_PARTITION_HANDLE GetPartition() const noexcept { return Part_; }
    WhpGpaPageTableManager& GetPtMgr() noexcept { return PtMgr_; }
    const WhpGpaPageTableManager& GetPtMgr() const noexcept { return PtMgr_; }
    uint32_t GetVpCount() const noexcept { return VpCount_; }
    bool UseHwDirtyTracking() const noexcept { return UseHwDirtyTracking_; }
    bool EnableRxDirtyFallback() const noexcept { return EnableRxDirtyFallback_; }
    bool SupportsVpStateXsave() const noexcept { return SupportsVpStateXsave_; }
    bool SupportsLegacyXsave() const noexcept { return SupportsLegacyXsave_; }
    bool SupportsRdtscExit() const noexcept { return SupportsRdtscExit_; }

private:
    WhpSharedPartition() = default;
    ~WhpSharedPartition();

    bool ConfigureAndCreateVps(const WhpDynLoad::WhpProbeResult& ProbeRes, uint32_t RequestedVps, std::string& OutErr);

    mutable std::shared_mutex PartLock_;
    std::mutex VpLock_;
    WhpDynLoad::WhpApi Api_{};
    WHV_PARTITION_HANDLE Part_ = nullptr;
    uint32_t VpCount_ = 0;
    uint32_t VpInUseMask_ = 0;
    bool Initialized_ = false;
    bool UseHwDirtyTracking_ = false;
    bool EnableRxDirtyFallback_ = false;
    bool SupportsVpStateXsave_ = false;
    bool SupportsLegacyXsave_ = false;
    bool SupportsRdtscExit_ = false;
    WhpGpaPageTableManager PtMgr_;
};

} // namespace KevlarBackend
