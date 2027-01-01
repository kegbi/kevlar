#include "core/memory/dirty_page_tracker.h"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace KevlarMem {

namespace {

std::atomic<DirtyPageTracker*> gActiveWriteHookTracker{ nullptr };

uint64_t AlignDownPage(uint64_t Addr) noexcept {
    return Addr & ~(kDirtyPageSize - 1ULL);
}

uint64_t AlignUpPage(uint64_t Size) noexcept {
    return (Size + (kDirtyPageSize - 1ULL)) & ~(kDirtyPageSize - 1ULL);
}

} // namespace

DirtyPageTracker* GetActiveWriteHookTracker() noexcept {
    return gActiveWriteHookTracker.load(std::memory_order_acquire);
}

void SetActiveWriteHookTracker(DirtyPageTracker* Tracker) noexcept {
    gActiveWriteHookTracker.store(Tracker, std::memory_order_release);
}

bool DirtyPageTracker::OverlapsSpanLocked(uint64_t Start, uint64_t End) const {
    for (const auto& S : Spans_) {
        const uint64_t SStart = S.Base;
        const uint64_t SEnd = S.Base + S.Size;
        if (Start < SEnd && SStart < End) {
            return true;
        }
    }
    return false;
}

bool DirtyPageTracker::AddSpan(uint64_t GuestBase, uint64_t Size, void* HostPtr, bool IsExecutable) {
    if (!HostPtr || Size == 0) return false;
    const uint64_t AlignedBase = AlignDownPage(GuestBase);
    const uint64_t Delta = GuestBase - AlignedBase;
    if (Delta != 0) return false;
    const uint64_t AlignedSize = AlignUpPage(Size);
    if (AlignedSize == 0 || AlignedBase + AlignedSize < AlignedBase) return false;
    const uint64_t PageCount = AlignedSize / kDirtyPageSize;

    std::lock_guard<std::mutex> Guard(Mu_);
    if (OverlapsSpanLocked(AlignedBase, AlignedBase + AlignedSize)) {
        return false;
    }

    SpanEntry Entry{};
    Entry.Base = AlignedBase;
    Entry.Size = AlignedSize;
    Entry.PageCount = PageCount;
    Entry.HostPtr = static_cast<uint8_t*>(HostPtr);
    Entry.IsExecutable = IsExecutable;
    Entry.DirtyBits.assign(static_cast<size_t>((PageCount + 63ULL) / 64ULL), 0ULL);
    Spans_.push_back(std::move(Entry));
    TrackedPages_ += PageCount;
    return true;
}

void DirtyPageTracker::ClearAll() {
    std::lock_guard<std::mutex> Guard(Mu_);
    Spans_.clear();
    DirtyList_.clear();
    PreWriteCleanPages_.clear();
    ForkedPages_.clear();
    HasEagerBaseline_ = false;
    TrackedPages_ = 0;
    TotalRestores_ = 0;
    TotalPagesRestored_ = 0;
    TotalBytesRestored_ = 0;
    LastRestorePages_ = 0;
    LastRestoreTouchedExec_ = false;
}

bool DirtyPageTracker::CaptureEagerBaseline() {
    std::lock_guard<std::mutex> Guard(Mu_);
    for (auto& S : Spans_) {
        if (!S.HostPtr || S.Size == 0) continue;
        S.EagerBaseline.resize(static_cast<size_t>(S.Size));
        std::memcpy(S.EagerBaseline.data(), S.HostPtr, static_cast<size_t>(S.Size));
    }
    HasEagerBaseline_ = !Spans_.empty();
    return HasEagerBaseline_;
}

bool DirtyPageTracker::ForkCleanPage(uint64_t GuestPageAddr, const void* CleanPage4K) {
    if (!CleanPage4K) return false;
    const uint64_t PageBase = AlignDownPage(GuestPageAddr);
    PageBuf Buf{};
    std::memcpy(Buf.data(), CleanPage4K, Buf.size());
    std::lock_guard<std::mutex> Guard(Mu_);
    ForkedPages_[PageBase] = Buf;
    return true;
}

bool DirtyPageTracker::RemoveForkedPage(uint64_t GuestPageAddr) {
    const uint64_t PageBase = AlignDownPage(GuestPageAddr);
    std::lock_guard<std::mutex> Guard(Mu_);
    return ForkedPages_.erase(PageBase) > 0;
}

bool DirtyPageTracker::FindSpanLocked(uint64_t PageBase, size_t& OutSpanIdx, uint64_t& OutPageIdx) const {
    for (size_t I = 0; I < Spans_.size(); ++I) {
        const auto& S = Spans_[I];
        if (PageBase >= S.Base && PageBase < S.Base + S.Size) {
            OutSpanIdx = I;
            OutPageIdx = (PageBase - S.Base) / kDirtyPageSize;
            return true;
        }
    }
    return false;
}

bool DirtyPageTracker::TestBitLocked(const SpanEntry& Span, uint64_t PageIdx) const noexcept {
    const size_t Word = static_cast<size_t>(PageIdx >> 6);
    const uint64_t Mask = 1ULL << (PageIdx & 63ULL);
    return (Span.DirtyBits[Word] & Mask) != 0ULL;
}

void DirtyPageTracker::SetBitLocked(SpanEntry& Span, uint64_t PageIdx) noexcept {
    const size_t Word = static_cast<size_t>(PageIdx >> 6);
    const uint64_t Mask = 1ULL << (PageIdx & 63ULL);
    Span.DirtyBits[Word] |= Mask;
}

void DirtyPageTracker::ClearBitLocked(SpanEntry& Span, uint64_t PageIdx) noexcept {
    const size_t Word = static_cast<size_t>(PageIdx >> 6);
    const uint64_t Mask = 1ULL << (PageIdx & 63ULL);
    Span.DirtyBits[Word] &= ~Mask;
}

void DirtyPageTracker::OnPreWrite(uint64_t GuestAddr, uint64_t Size) {
    if (Size == 0) return;
    const uint64_t FirstPage = AlignDownPage(GuestAddr);
    const uint64_t EndAddr = GuestAddr + Size;
    if (EndAddr <= GuestAddr) return;
    const uint64_t LastPage = AlignDownPage(EndAddr - 1ULL);

    std::lock_guard<std::mutex> Guard(Mu_);
    if (Spans_.empty()) return;

    for (uint64_t PageBase = FirstPage;; PageBase += kDirtyPageSize) {
        size_t SpanIdx = 0;
        uint64_t PageIdx = 0;
        if (FindSpanLocked(PageBase, SpanIdx, PageIdx)) {
            SpanEntry& Span = Spans_[SpanIdx];
            if (!TestBitLocked(Span, PageIdx)) {
                SetBitLocked(Span, PageIdx);
                DirtyList_.push_back(DirtyPageRef{ SpanIdx, PageIdx, PageBase });
                if (ForkedPages_.find(PageBase) == ForkedPages_.end() &&
                    Span.EagerBaseline.empty() &&
                    PreWriteCleanPages_.find(PageBase) == PreWriteCleanPages_.end()) {
                    PageBuf Clean{};
                    std::memcpy(Clean.data(), Span.HostPtr + (PageIdx * kDirtyPageSize), Clean.size());
                    PreWriteCleanPages_.emplace(PageBase, Clean);
                }
            }
        }
        if (PageBase == LastPage) break;
    }
}

bool DirtyPageTracker::MarkDirtyPostWrite(uint64_t GuestPageAddr) {
    const uint64_t PageBase = AlignDownPage(GuestPageAddr);
    std::lock_guard<std::mutex> Guard(Mu_);
    size_t SpanIdx = 0;
    uint64_t PageIdx = 0;
    if (!FindSpanLocked(PageBase, SpanIdx, PageIdx)) return false;
    SpanEntry& Span = Spans_[SpanIdx];
    if (ForkedPages_.find(PageBase) == ForkedPages_.end() && Span.EagerBaseline.empty()) {
        return false;
    }
    if (!TestBitLocked(Span, PageIdx)) {
        SetBitLocked(Span, PageIdx);
        DirtyList_.push_back(DirtyPageRef{ SpanIdx, PageIdx, PageBase });
    }
    return true;
}

uint64_t DirtyPageTracker::RestoreDirtyPages(bool* OutTouchedExec) {
    std::lock_guard<std::mutex> Guard(Mu_);
    uint64_t Restored = 0;
    bool TouchedExec = false;

    for (const auto& Ref : DirtyList_) {
        if (Ref.SpanIdx >= Spans_.size()) continue;
        SpanEntry& Span = Spans_[Ref.SpanIdx];
        uint8_t* Dst = Span.HostPtr + (Ref.PageIdx * kDirtyPageSize);

        const uint8_t* Src = nullptr;
        auto ForkIt = ForkedPages_.find(Ref.PageBase);
        if (ForkIt != ForkedPages_.end()) {
            Src = ForkIt->second.data();
        } else {
            auto PreIt = PreWriteCleanPages_.find(Ref.PageBase);
            if (PreIt != PreWriteCleanPages_.end()) {
                Src = PreIt->second.data();
            } else if (!Span.EagerBaseline.empty()) {
                Src = Span.EagerBaseline.data() + (Ref.PageIdx * kDirtyPageSize);
            }
        }

        if (Src) {
            std::memcpy(Dst, Src, kDirtyPageSize);
            Restored++;
            if (Span.IsExecutable) TouchedExec = true;
        }
        ClearBitLocked(Span, Ref.PageIdx);
    }

    DirtyList_.clear();
    PreWriteCleanPages_.clear();

    TotalRestores_++;
    TotalPagesRestored_ += Restored;
    TotalBytesRestored_ += Restored * kDirtyPageSize;
    LastRestorePages_ = Restored;
    LastRestoreTouchedExec_ = TouchedExec;
    if (OutTouchedExec) *OutTouchedExec = TouchedExec;
    return Restored;
}

uint64_t DirtyPageTracker::GetDirtyPageCount() const {
    std::lock_guard<std::mutex> Guard(Mu_);
    return static_cast<uint64_t>(DirtyList_.size());
}

uint64_t DirtyPageTracker::GetTrackedPageCount() const {
    std::lock_guard<std::mutex> Guard(Mu_);
    return TrackedPages_;
}

DirtyResetStats DirtyPageTracker::GetStats() const {
    std::lock_guard<std::mutex> Guard(Mu_);
    DirtyResetStats St{};
    St.TrackedSpans = static_cast<uint64_t>(Spans_.size());
    St.TrackedPages = TrackedPages_;
    St.ForkedPages = static_cast<uint64_t>(ForkedPages_.size());
    St.CurrentDirtyPages = static_cast<uint64_t>(DirtyList_.size());
    St.TotalRestores = TotalRestores_;
    St.TotalPagesRestored = TotalPagesRestored_;
    St.TotalBytesRestored = TotalBytesRestored_;
    St.LastRestorePages = LastRestorePages_;
    St.LastRestoreTouchedExec = LastRestoreTouchedExec_;
    return St;
}

std::vector<uint64_t> DirtyPageTracker::GetDirtyPages() const {
    std::lock_guard<std::mutex> Guard(Mu_);
    std::vector<uint64_t> Pages;
    Pages.reserve(DirtyList_.size());
    for (const auto& Ref : DirtyList_) {
        Pages.push_back(Ref.PageBase);
    }
    return Pages;
}

} // namespace KevlarMem
