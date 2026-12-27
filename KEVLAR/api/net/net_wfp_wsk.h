#pragma once

#include "include/common.h"
#include <cstdint>
#include <vector>

namespace NetWfpWsk {

struct ClassifyDispatchResult {
    NTSTATUS Status = 0;
    uint32_t ActionType = 0;
    uint32_t Rights = 0;
    uint64_t OutContext = 0;
    uint64_t FilterId = 0;
    uint32_t Flags = 0;
    bool Invoked = false;
};

void RegisterExports();
void ResetAll();

ClassifyDispatchResult DispatchClassify(
    uint32_t CalloutId,
    uint16_t LayerId,
    uint64_t FlowContext,
    const std::vector<uint8_t>& PayloadBytes);

} // namespace NetWfpWsk
