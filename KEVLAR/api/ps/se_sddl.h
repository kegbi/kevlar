#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>
#include <string>
#include <vector>

namespace SeSddl {

void RegisterExports();

uint32_t Align4(uint32_t Value);

bool ParseSidString(const std::wstring& Str, std::vector<uint8_t>& OutSid);

uint64_t BuildSelfRelativeSd(
    uc_engine* Uc,
    uint16_t ControlFlags,
    const uint8_t* Owner,
    uint32_t OwnerLen,
    const uint8_t* Group,
    uint32_t GroupLen,
    const uint8_t* Sacl,
    uint32_t SaclLen,
    const uint8_t* Dacl,
    uint32_t DaclLen,
    uint32_t& OutSize,
    uint32_t PoolTag = 'dSeS');

} // namespace SeSddl
