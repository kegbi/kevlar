#pragma once

#include "core/memory/dirty_page_tracker.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace KevlarBackend {

class WhpNestedNptManager;

// Opt-in wtf-style one-shot 0xCC basic-block/node coverage for WHP execution,
// backed by pristine 4 KB page snapshots registered in DirtyPageTracker.
// Under Nested SVM with 1 GiB NPT, 0xCC bytes are placed exclusively in shadow exec pages.
class WhpNodeCoverage {
public:
    struct Stats {
        uint64_t DriverBase = 0;
        size_t ArmedNodes = 0;
        size_t HitNodes = 0;
        size_t PristineForkedPages = 0;
        size_t NptSplitPages = 0;
    };

    static WhpNodeCoverage& Instance();

    static bool ParseNodeFile(const std::string& Path, std::vector<uint64_t>& OutRvas, std::string& OutErr);
    static bool ParseRangeSpec(const std::string& Spec, uint64_t& OutLo, uint64_t& OutHi);
    static bool DiscoverBasicBlockHeads(
        const uint8_t* ImageHost,
        uint64_t ImageSize,
        uint64_t LoRva,
        uint64_t HiRva,
        std::vector<uint64_t>& OutRvas);

    bool ArmNodes(
        uint64_t DriverBase,
        uint8_t* DriverHostBase,
        uint64_t ImageSize,
        const std::vector<uint64_t>& Rvas,
        KevlarMem::DirtyPageTracker* OptionalTracker = nullptr,
        bool DeferToNptSplit = false);

    bool IsNptSplitMode() const noexcept { return NptSplitMode_; }
    using GvaTranslateFn = bool (*)(void* Ctx, uint64_t Gva, uint64_t& OutGpa);
    size_t BindNptSplitPages(WhpNestedNptManager& Npt, GvaTranslateFn TranslateFn, void* TranslateCtx);

    void RegisterPristinePages(KevlarMem::DirtyPageTracker& Tracker) const;

    bool IsArmed() const noexcept { return ArmedFast_.load(std::memory_order_acquire); }

    bool TryHandleBreakpoint(uint64_t CandidateVa, uint8_t* OutOrigByte = nullptr, bool* OutReleasedNptPage = nullptr);
    bool GetOriginalByte(uint64_t Va, uint8_t& OutByte) const;
    void RecordExternalHit(uint64_t Va);
    void RestoreAllUnpatched();
    bool WriteReportJson(const std::string& OutPath) const;
    Stats GetStats() const;
    void Reset();

private:
    struct NodeEntry {
        uint64_t Rva = 0;
        uint8_t OrigByte = 0;
        bool Patched = false;
        bool Hit = false;
    };

    struct NptPageState {
        uint64_t PageGpa = 0;
        uint8_t* ShadowHost = nullptr;
        size_t RemainingArmed = 0;
    };

    using PageBuf = std::array<uint8_t, KevlarMem::kDirtyPageSize>;

    mutable std::mutex Mu_;
    std::atomic<bool> ArmedFast_{ false };
    bool NptSplitMode_ = false;
    WhpNestedNptManager* BoundNpt_ = nullptr;
    uint64_t DriverBase_ = 0;
    uint8_t* DriverHostBase_ = nullptr;
    uint64_t ImageSize_ = 0;
    size_t HitCount_ = 0;
    size_t NptSplitBoundCount_ = 0;
    std::unordered_map<uint64_t, NodeEntry> Nodes_;
    std::unordered_map<uint64_t, PageBuf> PristinePages_;
    std::unordered_map<uint64_t, NptPageState> NptPages_;
};

} // namespace KevlarBackend
