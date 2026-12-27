#pragma once

#include <cstdint>

namespace KevlarIoctlFraming {

struct XxteaSeedConfig {
    uint64_t BufXorSeed = 0;
    uint32_t PidXorSeed = 0;
    uint32_t KeyWord3 = 0;
    uint32_t DefaultBytes = 0;
    uint32_t DefaultRounds = 0;
};

void DeriveXxteaKey(
    uint64_t BufUcAddr,
    uint32_t CallerPid,
    uint32_t OutKey[4],
    const XxteaSeedConfig& Seed = {});

void XxteaEncryptWords(
    void* Buffer,
    uint32_t WordCount,
    uint32_t Rounds,
    const uint32_t Key[4]);

void XxteaDecryptWords(
    void* Buffer,
    uint32_t WordCount,
    uint32_t Rounds,
    const uint32_t Key[4]);

} // namespace KevlarIoctlFraming
