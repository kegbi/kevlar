#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace EdgeCoverage {

struct Stats {
    bool Enabled = false;
    uint64_t UniqueEdges = 0;
    uint64_t TotalHits = 0;
    uint64_t NewEdges = 0;
    uint64_t BaselineEdges = 0;
    uint32_t AflBitmapNonZero = 0;
    std::string AflBitmapPath;
    std::string CoverageOutPath;
    std::string CoverageBasePath;
};

namespace detail {
    extern std::atomic<bool> gEnabled;
}

inline bool IsEnabled() {
    return detail::gEnabled.load(std::memory_order_relaxed);
}

bool Initialize(const std::string& AflBitmapPath,
                const std::string& CoverageOutPath,
                const std::string& CoverageBasePath);

void RecordBlock(uint64_t Addr);

bool Finalize(Stats& OutStats);
Stats GetStats();
void Reset();

} // namespace EdgeCoverage
