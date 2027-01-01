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

enum class InsnTrapPolicy : uint8_t {
    Auto = 0,
    On = 1,
    Off = 2,
};

struct ImageIntegrityReport {
    bool IntegritySensitive = false;
    bool HasWritableExec = false;
    double MaxExecEntropy = 0.0;
    uint64_t TotalExecBytes = 0;
    std::string Reason;
};

bool ParseInsnTrapPolicy(const char* Str, InsnTrapPolicy& Out) noexcept;
const char* InsnTrapPolicyName(InsnTrapPolicy Policy) noexcept;
ImageIntegrityReport AssessImageIntegrityRisk(const uint8_t* DriverHostBase, uint64_t ImageSize);

enum class InsnTrapKind : uint8_t {
    Rdmsr = 1,
    Wrmsr = 2,
    MovFromCr3 = 3,
    MovToCr3 = 4,
    Invlpg = 5,
};

struct InsnTrapSite {
    uint64_t Va = 0;
    uint64_t Rva = 0;
    InsnTrapKind Kind = InsnTrapKind::Rdmsr;
    uint8_t InsLen = 0;
    uint8_t GprIdx = 0;
    uint8_t BaseGpr = 0xFF;  // 0xFE = RIP-relative, 0xFF = none
    uint8_t IndexGpr = 0xFF; // 0xFF = none
    uint8_t Scale = 0;
    uint8_t OrigByte = 0;
    bool Patched = false;
    int64_t Disp = 0;
};

// Persistent 0xCC trap table closing Hyper-V WHP architectural boundaries:
//   - MOV reg, CR3 (preserves synthetic CR3 bits such as PCID/bit-1)
//   - MOV CR3, reg (updates LogicalCr3, KPROCESS.DirectoryTableBase, and GuestPageTables)
//   - RDMSR / WRMSR (catches pass-through MSRs like 0xE7/0xE8 rejected by MsrActionList)
class WhpInsnTraps {
public:
    static WhpInsnTraps& Instance();

    bool ArmDriverImage(
        uint64_t DriverBase,
        uint8_t* DriverHostBase,
        uint64_t ImageSize,
        KevlarMem::DirtyPageTracker* OptionalTracker = nullptr,
        InsnTrapPolicy Policy = InsnTrapPolicy::Auto,
        ImageIntegrityReport* OutReport = nullptr);

    void RegisterPristinePages(KevlarMem::DirtyPageTracker& Tracker) const;

    bool IsArmed() const noexcept { return ArmedFast_.load(std::memory_order_acquire); }
    bool Lookup(uint64_t CandidateVa, InsnTrapSite& OutSite) const;
    void RestoreAll();
    size_t ArmedCount() const;
    void Reset();

private:
    using PageBuf = std::array<uint8_t, KevlarMem::kDirtyPageSize>;

    mutable std::mutex Mu_;
    std::atomic<bool> ArmedFast_{ false };
    uint64_t DriverBase_ = 0;
    uint8_t* DriverHostBase_ = nullptr;
    uint64_t ImageSize_ = 0;
    std::unordered_map<uint64_t, InsnTrapSite> Sites_;
    std::unordered_map<uint64_t, PageBuf> PristinePages_;
};

} // namespace KevlarBackend
