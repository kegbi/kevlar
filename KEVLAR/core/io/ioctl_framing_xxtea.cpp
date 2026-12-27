#include "core/io/ioctl_framing_xxtea.h"

namespace KevlarIoctlFraming {

namespace {

uint32_t XxteaMx(uint32_t Z, uint32_t Y, uint32_t Sum, const uint32_t K[4], uint32_t P, uint32_t E) {
    uint32_t Part1 = (K[(E ^ P) & 3u] ^ Z) + (Y ^ Sum);
    uint32_t Part2 = ((16u * Z) ^ (Y >> 3)) + ((4u * Y) ^ (Z >> 5));
    return Part1 ^ Part2;
}

} // namespace

void DeriveXxteaKey(
    uint64_t BufUcAddr,
    uint32_t CallerPid,
    uint32_t OutKey[4],
    const XxteaSeedConfig& Seed)
{
    uint64_t V48 = BufUcAddr ^ Seed.BufXorSeed;
    uint32_t V49 = CallerPid ^ Seed.PidXorSeed;
    OutKey[0] = (uint32_t)(V48 & 0xFFFFFFFFu);
    OutKey[1] = (uint32_t)((V48 >> 32) & 0xFFFFFFFFu);
    OutKey[2] = V49;
    OutKey[3] = Seed.KeyWord3;
}

void XxteaEncryptWords(
    void* Buffer,
    uint32_t WordCount,
    uint32_t Rounds,
    const uint32_t Key[4])
{
    if (!Buffer || WordCount < 2 || Rounds == 0) return;
    constexpr uint32_t Delta = 0x9E3779B9u;
    auto* V = (uint32_t*)Buffer;
    uint32_t Sum = 0;
    uint32_t Z = V[WordCount - 1];
    for (uint32_t Round = 0; Round < Rounds; Round++) {
        Sum += Delta;
        uint32_t E = (Sum >> 2) & 3u;
        for (uint32_t P = 0; P < WordCount - 1; P++) {
            uint32_t Y = V[P + 1];
            V[P] += XxteaMx(Z, Y, Sum, Key, P, E);
            Z = V[P];
        }
        uint32_t Y = V[0];
        V[WordCount - 1] += XxteaMx(Z, Y, Sum, Key, WordCount - 1, E);
        Z = V[WordCount - 1];
    }
}

void XxteaDecryptWords(
    void* Buffer,
    uint32_t WordCount,
    uint32_t Rounds,
    const uint32_t Key[4])
{
    if (!Buffer || WordCount < 2 || Rounds == 0) return;
    constexpr uint32_t Delta = 0x9E3779B9u;
    auto* V = (uint32_t*)Buffer;
    uint32_t Sum = Rounds * Delta;
    uint32_t Y = V[0];
    while (Sum != 0) {
        uint32_t E = (Sum >> 2) & 3u;
        for (uint32_t P = WordCount - 1; P > 0; P--) {
            uint32_t Z = V[P - 1];
            V[P] -= XxteaMx(Z, Y, Sum, Key, P, E);
            Y = V[P];
        }
        uint32_t Z = V[WordCount - 1];
        V[0] -= XxteaMx(Z, Y, Sum, Key, 0, E);
        Y = V[0];
        Sum -= Delta;
    }
}

} // namespace KevlarIoctlFraming
