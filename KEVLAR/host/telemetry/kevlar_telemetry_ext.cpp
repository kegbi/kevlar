#include "host/config/kevlar_telemetry.h"
#include "host/config/config.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/timing_spoof.h"
#include "core/memory/unicorn_memory.h"
#include "include/unaligned_io.h"

#include <cstdio>
#include <ostream>

namespace KevlarTelemetry {

namespace {

std::string HexU64(uint64_t V) {
    char Buf[32] = {};
    sprintf_s(Buf, "0x%llx", (unsigned long long)V);
    return std::string(Buf);
}

} // namespace

void RecordMmCopyMemory(
    bool IsPhysical,
    uint64_t SourceAddr,
    uint64_t TargetAddr,
    uint64_t Size,
    uint64_t BytesTransferred,
    uint32_t Status,
    uint64_t CallerRva)
{
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    if (S.MmCopyRecords.size() >= 1024) return;
    S.MmCopyRecords.push_back(MmCopyRecord{
        IsPhysical, SourceAddr, TargetAddr, Size, BytesTransferred, CallerRva, Status
    });
}

void SetBackendInfo(const BackendTelemetry& Info) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.Backend = Info;
}

void SetBackendActive(const std::string& Active, const std::string& FallbackReason) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.Backend.Active = Active;
    if (!FallbackReason.empty()) {
        S.Backend.FallbackReason = FallbackReason;
    }
}

void SetWhpNestedSvm(bool Active) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.Backend.WhpNestedSvm = Active;
}

void IncrementBackendSwitches() {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.Backend.Switches++;
}

void SetWhpInitSeconds(double InitSeconds) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.WhpInitSeconds = InitSeconds;
}

void RecordWhpExit(WhpExitCounter Counter) noexcept {
    auto& S = Get();
    switch (Counter) {
    case WhpExitCounter::MemSentinel:  S.WhpMemSentinel.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::MemSysmod:    S.WhpMemSysmod.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::MemOther:     S.WhpMemOther.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::FastSentinel: S.WhpFastSentinel.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::FastSysmod:   S.WhpFastSysmod.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::Cpuid:        S.WhpCpuid.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::Rdtsc:        S.WhpRdtsc.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::Msr:          S.WhpMsr.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::IoPort:       S.WhpIoPort.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::Exception:         S.WhpException.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::Canceled:          S.WhpCanceled.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedCr3:         S.WhpNestedCr3.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedInvlpg:      S.WhpNestedInvlpg.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedCr8:         S.WhpNestedCr8.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedCr0Cr4:      S.WhpNestedCr0Cr4.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedDr:          S.WhpNestedDr.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedNpf:         S.WhpNestedNpf.fetch_add(1, std::memory_order_relaxed); break;
    case WhpExitCounter::NestedVmexitOther: S.WhpNestedVmexitOther.fetch_add(1, std::memory_order_relaxed); break;
    }
}

void SetReplayDirtyStats(const ReplayDirtyTelemetry& Stats) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.ReplayDirty = Stats;
}

namespace detail {

void WriteExtendedSummaryFields(std::ostream& Out, const State& S) {
    if (const uint8_t* Kusd = (const uint8_t*)UnicornMem::UcToHost(KUSD_BASE_UC)) {
        const uint32_t TickMult = ReadLe<uint32_t>(Kusd + 0x004);
        const uint64_t TickQuad = (uint64_t)ReadKSystemTime((const volatile uint8_t*)(Kusd + 0x320));
        const uint32_t Cookie = ReadLe<uint32_t>(Kusd + 0x330);
        const uint64_t IntTime = (uint64_t)ReadKSystemTime((const volatile uint8_t*)(Kusd + 0x008));
        const uint64_t SysTime = (uint64_t)ReadKSystemTime((const volatile uint8_t*)(Kusd + 0x014));
        Out << ",\n  \"kusd\": {\n";
        Out << "    \"frozen\": " << (IsKusdFrozen() ? "true" : "false") << ",\n";
        Out << "    \"tick_count_multiplier\": \"" << HexU64(TickMult) << "\",\n";
        Out << "    \"tick_count_quad\": \"" << HexU64(TickQuad) << "\",\n";
        Out << "    \"cookie\": \"" << HexU64(Cookie) << "\",\n";
        Out << "    \"interrupt_time\": \"" << HexU64(IntTime) << "\",\n";
        Out << "    \"system_time\": \"" << HexU64(SysTime) << "\"\n";
        Out << "  }";
    }

    Out << ",\n  \"mm_copy_memory\": [\n";
    for (size_t I = 0; I < S.MmCopyRecords.size(); ++I) {
        const auto& M = S.MmCopyRecords[I];
        Out << "    {\"kind\": \"" << (M.IsPhysical ? "physical" : "virtual")
            << "\", \"source\": \"" << HexU64(M.SourceAddr)
            << "\", \"target\": \"" << HexU64(M.TargetAddr)
            << "\", \"size\": " << M.Size
            << ", \"bytes_transferred\": " << M.BytesTransferred
            << ", \"status\": \"" << HexU64(M.Status)
            << "\", \"caller_rva\": \"" << HexU64(M.CallerRva) << "\"}"
            << (I + 1 < S.MmCopyRecords.size() ? "," : "") << "\n";
    }
    Out << "  ]";
    Out << ",\n  \"backend\": {\n";
    Out << "    \"requested\": \"" << JsonEscape(S.Backend.Requested) << "\",\n";
    Out << "    \"active\": \"" << JsonEscape(S.Backend.Active) << "\",\n";
    Out << "    \"whp_available\": " << (S.Backend.WhpAvailable ? "true" : "false") << ",\n";
    Out << "    \"whp_nested_svm\": " << (S.Backend.WhpNestedSvm ? "true" : "false") << ",\n";
    Out << "    \"whp_probe_reason\": \"" << JsonEscape(S.Backend.WhpProbeReason) << "\",\n";
    Out << "    \"fallback_reason\": \"" << JsonEscape(S.Backend.FallbackReason) << "\",\n";
    Out << "    \"fast_tcg\": " << (S.Backend.FastTcg ? "true" : "false") << ",\n";
    Out << "    \"switches\": " << S.Backend.Switches << ",\n";
    Out << "    \"whp_init_seconds\": " << S.WhpInitSeconds << ",\n";
    Out << "    \"whp_exits\": {\n";
    Out << "      \"mem_sentinel\": " << S.WhpMemSentinel.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"fast_sentinel\": " << S.WhpFastSentinel.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"fast_sysmod\": " << S.WhpFastSysmod.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"mem_sysmod\": " << S.WhpMemSysmod.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"mem_other\": " << S.WhpMemOther.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"cpuid\": " << S.WhpCpuid.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"rdtsc\": " << S.WhpRdtsc.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"msr\": " << S.WhpMsr.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"io_port\": " << S.WhpIoPort.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"exception\": " << S.WhpException.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"canceled\": " << S.WhpCanceled.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_cr3\": " << S.WhpNestedCr3.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_invlpg\": " << S.WhpNestedInvlpg.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_cr8\": " << S.WhpNestedCr8.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_cr0_cr4\": " << S.WhpNestedCr0Cr4.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_dr\": " << S.WhpNestedDr.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_npf\": " << S.WhpNestedNpf.load(std::memory_order_relaxed) << ",\n";
    Out << "      \"nested_vmexit_other\": " << S.WhpNestedVmexitOther.load(std::memory_order_relaxed) << "\n";
    Out << "    }\n";
    Out << "  }";
    if (S.ReplayDirty.Checkpoints > 0) {
        Out << ",\n  \"replay_dirty_reset\": {\n";
        Out << "    \"checkpoints\": " << S.ReplayDirty.Checkpoints << ",\n";
        Out << "    \"restores\": " << S.ReplayDirty.Restores << ",\n";
        Out << "    \"pages_restored\": " << S.ReplayDirty.PagesRestored << ",\n";
        Out << "    \"bytes_restored\": " << S.ReplayDirty.BytesRestored << ",\n";
        Out << "    \"forked_pages\": " << S.ReplayDirty.ForkedPages << ",\n";
        Out << "    \"tracked_pages\": " << S.ReplayDirty.TrackedPages << "\n";
        Out << "  }";
    }
}

} // namespace detail

} // namespace KevlarTelemetry
