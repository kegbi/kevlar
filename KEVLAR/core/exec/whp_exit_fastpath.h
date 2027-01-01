#pragma once

#include "core/exec/cpu_backend.h"
#include "core/exec/whp_insn_traps.h"
#include "host/config/kevlar_telemetry.h"

#include <cstdint>
#include <string_view>

struct uc_struct;
typedef struct uc_struct uc_engine;

struct StubEntry;

namespace KevlarBackend {
class WhpBackend;

namespace WhpExitFastpath {

bool ApiNeedsFullFpDrSync(std::string_view Name, bool LogCallstack = false) noexcept;
bool SentinelNeedsFullFpDrSync(const StubEntry* Entry) noexcept;
bool TryFastApiCall(
    WhpBackend& B,
    uc_engine* Uc,
    const char* Name,
    bool IsUnimplStub,
    bool LogCallstack,
    uint8_t ExitCr8,
    KevlarTelemetry::WhpExitCounter FastCounter);
bool TryFastSentinelCall(WhpBackend& B, uc_engine* Uc, const StubEntry* Entry, uint8_t ExitCr8);
bool TryBounceStepOnShadowUc(WhpBackend& B, uint64_t Rip, bool IsRepIo, bool& OutHandled, RunSliceResult& OutStop);
bool TryHandleInvlpgTrap(WhpBackend& B, uint64_t TrapRip, const InsnTrapSite& Site);
bool TryHandleDemandPteOverrideFault(WhpBackend& B, uint64_t FaultAddr, uint64_t ErrCode);

} // namespace WhpExitFastpath
} // namespace KevlarBackend
