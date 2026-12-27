#pragma once

#include "include/common.h"
#include <cstdint>

namespace SeSecurityOps {

void RegisterExports();
void ResetAll();

bool LookupSyntheticTokenHandle(HANDLE Handle, uint64_t& OutTokenUc);
bool CloseSyntheticTokenHandle(HANDLE Handle);

} // namespace SeSecurityOps
