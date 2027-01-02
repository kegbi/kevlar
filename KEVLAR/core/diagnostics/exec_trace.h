#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <unicorn/unicorn.h>
#include <vector>

namespace ExecTrace {

struct DivergenceInfo {
    bool Diverged = false;
    uint64_t Step = 0;
    uint64_t ExpectedRip = 0;
    uint32_t ExpectedSize = 0;
    uint64_t ActualRip = 0;
    uint32_t ActualSize = 0;
    std::string Reason;
};

struct WatchRvaHit {
    uint64_t Rva = 0;
    uint64_t Hits = 0;
};

namespace detail {
    extern std::atomic<bool> gTraceActive;
    extern std::atomic<bool> gCheckActive;
}

inline bool IsTraceOrCheckEnabled() {
    return detail::gTraceActive.load(std::memory_order_relaxed) ||
           detail::gCheckActive.load(std::memory_order_relaxed);
}

inline bool IsCheckEnabled() {
    return detail::gCheckActive.load(std::memory_order_relaxed);
}

bool Initialize(const std::string& TraceOutPath, const std::string& CheckInPath);
void OnBlock(uc_engine* Uc, uint64_t Addr, uint32_t Size);
bool Finalize(bool& OutDiverged);
DivergenceInfo GetDivergenceInfo();

void InitWatchRvas(const std::vector<uint64_t>& WatchRvas);
void RecordWatchRvaHitFromRegs(
    uint64_t Rva, uint64_t Address,
    uint64_t Rax, uint64_t Rcx, uint64_t Rdx, uint64_t Rbx,
    uint64_t Rsp, uint64_t R8, uint64_t R9);
bool InstallWatchRvaHooks(uc_engine* Uc, const std::vector<uint64_t>& WatchRvas);
bool InstallStopRvaHook(uc_engine* Uc, uint64_t StopRva);
std::vector<WatchRvaHit> GetWatchRvaHits();

void Reset();

} // namespace ExecTrace
