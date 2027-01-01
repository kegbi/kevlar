#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace KevlarMem {

inline constexpr uint64_t kDirtyPageSize = 4096ULL;

struct DirtyResetStats {
    uint64_t TrackedSpans = 0;
    uint64_t TrackedPages = 0;
    uint64_t ForkedPages = 0;
    uint64_t CurrentDirtyPages = 0;
    uint64_t TotalRestores = 0;
    uint64_t TotalPagesRestored = 0;
    uint64_t TotalBytesRestored = 0;
    uint64_t LastRestorePages = 0;
    bool LastRestoreTouchedExec = false;
};

class DirtyPageTracker {
public:
    bool AddSpan(uint64_t GuestBase, uint64_t Size, void* HostPtr, bool IsExecutable = false);
    void ClearAll();

    // Optional eager baseline copy for post-write dirty-bitmap backends (e.g. WHP).
    bool CaptureEagerBaseline();

    // Ram_t-style explicit pristine 4 KB page override (takes precedence over pre-write/eager baseline).
    bool ForkCleanPage(uint64_t GuestPageAddr, const void* CleanPage4K);
    bool RemoveForkedPage(uint64_t GuestPageAddr);

    // Pre-write hook: records dirty bit and forks pristine 4 KB copy on first touch.
    void OnPreWrite(uint64_t GuestAddr, uint64_t Size);

    // Post-write mark for hardware dirty-bitmap / RX->RWX backends where baseline already exists.
    bool MarkDirtyPostWrite(uint64_t GuestPageAddr);

    // Restores only pages touched since the last restore (or checkpoint).
    uint64_t RestoreDirtyPages(bool* OutTouchedExec = nullptr);

    uint64_t GetDirtyPageCount() const;
    uint64_t GetTrackedPageCount() const;
    DirtyResetStats GetStats() const;
    std::vector<uint64_t> GetDirtyPages() const;

private:
    struct SpanEntry {
        uint64_t Base = 0;
        uint64_t Size = 0;
        uint64_t PageCount = 0;
        uint8_t* HostPtr = nullptr;
        bool IsExecutable = false;
        std::vector<uint64_t> DirtyBits;
        std::vector<uint8_t> EagerBaseline;
    };

    struct DirtyPageRef {
        size_t SpanIdx = 0;
        uint64_t PageIdx = 0;
        uint64_t PageBase = 0;
    };

    using PageBuf = std::array<uint8_t, kDirtyPageSize>;

    bool FindSpanLocked(uint64_t PageBase, size_t& OutSpanIdx, uint64_t& OutPageIdx) const;
    bool TestBitLocked(const SpanEntry& Span, uint64_t PageIdx) const noexcept;
    void SetBitLocked(SpanEntry& Span, uint64_t PageIdx) noexcept;
    void ClearBitLocked(SpanEntry& Span, uint64_t PageIdx) noexcept;
    bool OverlapsSpanLocked(uint64_t Start, uint64_t End) const;

    mutable std::mutex Mu_;
    std::vector<SpanEntry> Spans_;
    std::vector<DirtyPageRef> DirtyList_;
    std::unordered_map<uint64_t, PageBuf> PreWriteCleanPages_;
    std::unordered_map<uint64_t, PageBuf> ForkedPages_;
    bool HasEagerBaseline_ = false;
    uint64_t TrackedPages_ = 0;
    uint64_t TotalRestores_ = 0;
    uint64_t TotalPagesRestored_ = 0;
    uint64_t TotalBytesRestored_ = 0;
    uint64_t LastRestorePages_ = 0;
    bool LastRestoreTouchedExec_ = false;
};

DirtyPageTracker* GetActiveWriteHookTracker() noexcept;
void SetActiveWriteHookTracker(DirtyPageTracker* Tracker) noexcept;

} // namespace KevlarMem
