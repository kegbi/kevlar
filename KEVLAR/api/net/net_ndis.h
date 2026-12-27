#pragma once

#include <cstdint>

namespace NetNdis {

void RegisterExports();
void ResetAll();

void TrackNdisAlloc(uint64_t Addr, uint64_t Size, uint32_t Tag);
bool UntrackNdisAlloc(uint64_t Addr);

} // namespace NetNdis
