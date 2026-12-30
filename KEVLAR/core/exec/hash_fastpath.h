#pragma once

#include <cstdint>
#include <unicorn/unicorn.h>

namespace HashFastpath {

void Reset();

// Scans driver executable memory for standard FIPS-180-4 hash routines
// (SHA-1, SHA-256, SHA-512, and 8-byte little-endian SHA-256(u64)).
// Every candidate self-verifies bit-exact against the guest on its first call
// before accelerating subsequent calls in native C++.
void ScanAndInstall(uc_engine* Uc, uint64_t ImageBase, uint64_t ImageSize);

void LogStats();

} // namespace HashFastpath
