#pragma once

#include "core/exec/cpu_backend.h"
#include "core/memory/dirty_page_tracker.h"
#include "host/config/mini_json.h"

#include <cstdint>
#include <string>
#include <unicorn/unicorn.h>
#include <windows.h>

namespace KevlarSnapshot::detail {

struct ReplayDirtyState {
    KevlarMem::DirtyPageTracker Tracker;
    KevlarBackend::GuestCpuState SavedCpu{};
    bool Active = false;
    bool AutoReset = false;
    uint64_t Checkpoints = 0;
    uc_hook PrimaryWriteHook = 0;

    void NotifyHostPreWrite(uint64_t GuestAddr, uint64_t Size);
    void Cleanup(uc_engine* Uc);
};

bool TryHandleDirtyReplayOp(
    uc_engine* Uc,
    const std::string& Op,
    const MiniJson::Value& OpObj,
    const LARGE_INTEGER& Freq,
    ReplayDirtyState& State);

void MaybeAutoResetAfterOp(
    uc_engine* Uc,
    const std::string& Op,
    ReplayDirtyState& State);

} // namespace KevlarSnapshot::detail
