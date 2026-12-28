#pragma once

#include "include/common.h"
#include <cstdint>
#include <iosfwd>
#include <string>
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
void ExportSnapshot(std::ostream& Out);
void ImportSnapshotRow(
    uint32_t Id,
    uint32_t Version,
    uint32_t Flags,
    uint64_t ClassifyFn,
    uint64_t NotifyFn,
    uint64_t FlowDeleteFn,
    const std::string& GuidHex);

ClassifyDispatchResult DispatchClassify(
    uint32_t CalloutId,
    uint16_t LayerId,
    uint64_t FlowContext,
    const std::vector<uint8_t>& PayloadBytes);

} // namespace NetWfpWsk
