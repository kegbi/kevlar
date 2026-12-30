#pragma once

#include <cstdint>
#include <unicorn/unicorn.h>

// Generic straight-line pure-SSE2 basic-block run accelerator.
// Compiles contiguous branchless XMM-only runs (optionally reading from a single
// GPR-based constant table via displacement-only addressing) into a compact IR
// and executes them directly with host SSE2 intrinsics.
namespace Sse2Fastpath {

bool TryExecPureSse2Run(
    uc_engine* Uc,
    uint64_t Addr,
    uint64_t& OutNextRip,
    uint32_t& OutInsns);

void ResetCache();

} // namespace Sse2Fastpath
