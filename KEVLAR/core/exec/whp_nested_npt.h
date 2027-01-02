#pragma once

#include "core/exec/whp_dynload.h"
#include "core/exec/whp_nested_svm.h"

#include <cstddef>
#include <cstdint>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>

namespace KevlarBackend {

// Dedicated 8 MiB GPA region for L1 Nested Page Tables (isolated from L2 PTs, L1 trampoline, and guest RAM).
//   +0x000000..+0x1FFFFF: 512 x 4 KB NPT page-table frames (Frame 0 = PML4, Frame 1 = 512 GiB 1 GiB PDPT).
//   +0x200000..+0x7FFFFF: 1,536 x 4 KB shadow execute pages for split-page stealth hooks/coverage.
inline constexpr uint64_t kWhpNestedNptBaseGpa     = 0x02400000ULL;
inline constexpr uint64_t kWhpNestedNptRegionSize  = 0x00800000ULL; // 8 MiB
inline constexpr uint64_t kWhpNestedNptPtBytes     = 0x00200000ULL; // 2 MiB (512 frames)
inline constexpr uint64_t kWhpNestedNptShadowOff   = 0x00200000ULL;
inline constexpr uint64_t kWhpNestedNptMaxFrames   = kWhpNestedNptPtBytes / 0x1000ULL;
inline constexpr uint64_t kWhpNestedNptMaxShadows  = (kWhpNestedNptRegionSize - kWhpNestedNptShadowOff) / 0x1000ULL;

enum class NpfAction : uint8_t {
    Unhandled = 0,
    ResumedSplitExec = 1,
    BounceWriteWatch = 2,
};

class WhpNestedNptManager {
public:
    WhpNestedNptManager() = default;
    ~WhpNestedNptManager();

    WhpNestedNptManager(const WhpNestedNptManager&) = delete;
    WhpNestedNptManager& operator=(const WhpNestedNptManager&) = delete;

    bool Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part);
    void Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part);

    uint64_t GetNCr3Gpa() const noexcept { return kWhpNestedNptBaseGpa; }
    bool IsInitialized() const noexcept { return BaseMem_ != nullptr; }

    // Split GPA to 4 KB, allocate a shadow exec page copied from CleanBytes4K, and arm the NPT PTE
    // to map the original clean page with NX=1 (reads see pristine bytes with 0 exits; fetch exits #NPF).
    bool ArmSplitExecPage(uint64_t TargetGpa, const void* CleanBytes4K, uint8_t*& OutShadowExecHost);
    // Restore original page (RWX, or RO if also write-watched) and drop split-exec tracking.
    bool ReleaseSplitExecPage(uint64_t TargetGpa);

    // Split GPA to 4 KB and clear RW bit so writes exit #NPF for single-step shadow observation.
    bool ArmWriteWatchPage(uint64_t TargetGpa);
    bool IsWriteWatchPage(uint64_t FaultGpa) const;

    // Handle AMD SVM #NPF (ExitCode = 0x400, ExitInfo1 = fault bits, ExitInfo2 = fault GPA).
    NpfAction HandleNpf(uint64_t FaultGpa, uint64_t ExitInfo1, SvmVmcb* Vmcb);

    size_t ActiveSplitPageCount() const;
    size_t WriteWatchPageCount() const;

private:
    struct SplitPageEntry {
        uint64_t TargetGpa = 0;
        uint64_t ShadowGpa = 0;
        uint8_t* ShadowHost = nullptr;
        uint64_t* PtePtr = nullptr;
        bool InExecView = false;
    };

    uint64_t AllocPtFrameLocked();
    uint64_t* PtFramePtrLocked(uint64_t FrameGpa) const noexcept;
    uint64_t* SplitTo4kPteLocked(uint64_t PageGpa);
    uint64_t MakeCleanPteLocked(uint64_t PageGpa, bool NonExec) const noexcept;

    mutable std::shared_mutex Mu_;
    uint8_t* BaseMem_ = nullptr;
    uint64_t NextPtFrame_ = 2; // Frame 0 = PML4, Frame 1 = 512 GiB PDPT
    uint64_t NextShadowSlot_ = 0;
    std::unordered_map<uint64_t, SplitPageEntry> SplitPages_;
    std::unordered_set<uint64_t> WriteWatchPages_;
};

} // namespace KevlarBackend
