#include "core/exec/hash_fastpath.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <vector>

namespace HashFastpath {
namespace {

inline uint32_t RotL32(uint32_t X, int N) { return (X << N) | (X >> (32 - N)); }
inline uint32_t RotR32(uint32_t X, int N) { return (X >> N) | (X << (32 - N)); }
inline uint64_t RotR64(uint64_t X, int N) { return (X >> N) | (X << (64 - N)); }

inline uint32_t LoadBe32(const uint8_t* P) {
    return ((uint32_t)P[0] << 24) | ((uint32_t)P[1] << 16) | ((uint32_t)P[2] << 8) | (uint32_t)P[3];
}
inline void StoreBe32(uint8_t* P, uint32_t V) {
    P[0] = (uint8_t)(V >> 24); P[1] = (uint8_t)(V >> 16); P[2] = (uint8_t)(V >> 8); P[3] = (uint8_t)V;
}
inline uint64_t LoadBe64(const uint8_t* P) {
    return ((uint64_t)LoadBe32(P) << 32) | (uint64_t)LoadBe32(P + 4);
}
inline void StoreBe64(uint8_t* P, uint64_t V) {
    StoreBe32(P, (uint32_t)(V >> 32)); StoreBe32(P + 4, (uint32_t)V);
}

void Sha1Block(uint32_t H[5], const uint8_t Block[64]) {
    uint32_t W[80];
    for (int I = 0; I < 16; ++I) W[I] = LoadBe32(Block + I * 4);
    for (int I = 16; I < 80; ++I) W[I] = RotL32(W[I - 3] ^ W[I - 8] ^ W[I - 14] ^ W[I - 16], 1);
    uint32_t A = H[0], B = H[1], C = H[2], D = H[3], E = H[4];
    for (int I = 0; I < 80; ++I) {
        uint32_t F = 0, K = 0;
        if (I < 20)      { F = (B & C) | ((~B) & D);           K = 0x5A827999u; }
        else if (I < 40) { F = B ^ C ^ D;                      K = 0x6ED9EBA1u; }
        else if (I < 60) { F = (B & C) | (B & D) | (C & D);    K = 0x8F1BBCDCu; }
        else             { F = B ^ C ^ D;                      K = 0xCA62C1D6u; }
        uint32_t T = RotL32(A, 5) + F + E + K + W[I];
        E = D; D = C; C = RotL32(B, 30); B = A; A = T;
    }
    H[0] += A; H[1] += B; H[2] += C; H[3] += D; H[4] += E;
}

void Sha1Compute(const uint8_t* Data, uint64_t Len, uint8_t Out[20]) {
    uint32_t H[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    uint64_t Off = 0;
    while (Len - Off >= 64) { Sha1Block(H, Data + Off); Off += 64; }
    uint8_t Tail[128]{};
    const size_t Rem = (size_t)(Len - Off);
    if (Rem > 0) memcpy(Tail, Data + Off, Rem);
    Tail[Rem] = 0x80u;
    const size_t PadLen = (Rem < 56) ? 64u : 128u;
    StoreBe64(Tail + PadLen - 8, Len * 8ULL);
    Sha1Block(H, Tail);
    if (PadLen == 128u) Sha1Block(H, Tail + 64);
    for (int I = 0; I < 5; ++I) StoreBe32(Out + I * 4, H[I]);
}

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

void Sha256Block(uint32_t H[8], const uint8_t Block[64]) {
    uint32_t W[64];
    for (int I = 0; I < 16; ++I) W[I] = LoadBe32(Block + I * 4);
    for (int I = 16; I < 64; ++I) {
        uint32_t S0 = RotR32(W[I - 15], 7) ^ RotR32(W[I - 15], 18) ^ (W[I - 15] >> 3);
        uint32_t S1 = RotR32(W[I - 2], 17) ^ RotR32(W[I - 2], 19) ^ (W[I - 2] >> 10);
        W[I] = W[I - 16] + S0 + W[I - 7] + S1;
    }
    uint32_t A=H[0], B=H[1], C=H[2], D=H[3], E=H[4], F=H[5], G=H[6], HH=H[7];
    for (int I = 0; I < 64; ++I) {
        uint32_t S1 = RotR32(E, 6) ^ RotR32(E, 11) ^ RotR32(E, 25);
        uint32_t Ch = (E & F) ^ ((~E) & G);
        uint32_t T1 = HH + S1 + Ch + kSha256K[I] + W[I];
        uint32_t S0 = RotR32(A, 2) ^ RotR32(A, 13) ^ RotR32(A, 22);
        uint32_t Maj = (A & B) ^ (A & C) ^ (B & C);
        uint32_t T2 = S0 + Maj;
        HH = G; G = F; F = E; E = D + T1; D = C; C = B; B = A; A = T1 + T2;
    }
    H[0]+=A; H[1]+=B; H[2]+=C; H[3]+=D; H[4]+=E; H[5]+=F; H[6]+=G; H[7]+=HH;
}

void Sha256Compute(const uint8_t* Data, uint64_t Len, uint8_t Out[32]) {
    uint32_t H[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t Off = 0;
    while (Len - Off >= 64) { Sha256Block(H, Data + Off); Off += 64; }
    uint8_t Tail[128]{};
    const size_t Rem = (size_t)(Len - Off);
    if (Rem > 0) memcpy(Tail, Data + Off, Rem);
    Tail[Rem] = 0x80u;
    const size_t PadLen = (Rem < 56) ? 64u : 128u;
    StoreBe64(Tail + PadLen - 8, Len * 8ULL);
    Sha256Block(H, Tail);
    if (PadLen == 128u) Sha256Block(H, Tail + 64);
    for (int I = 0; I < 8; ++I) StoreBe32(Out + I * 4, H[I]);
}

constexpr uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

void Sha512Block(uint64_t H[8], const uint8_t Block[128]) {
    uint64_t W[80];
    for (int I = 0; I < 16; ++I) W[I] = LoadBe64(Block + I * 8);
    for (int I = 16; I < 80; ++I) {
        uint64_t S0 = RotR64(W[I - 15], 1) ^ RotR64(W[I - 15], 8) ^ (W[I - 15] >> 7);
        uint64_t S1 = RotR64(W[I - 2], 19) ^ RotR64(W[I - 2], 61) ^ (W[I - 2] >> 6);
        W[I] = W[I - 16] + S0 + W[I - 7] + S1;
    }
    uint64_t A=H[0], B=H[1], C=H[2], D=H[3], E=H[4], F=H[5], G=H[6], HH=H[7];
    for (int I = 0; I < 80; ++I) {
        uint64_t S1 = RotR64(E, 14) ^ RotR64(E, 18) ^ RotR64(E, 41);
        uint64_t Ch = (E & F) ^ ((~E) & G);
        uint64_t T1 = HH + S1 + Ch + kSha512K[I] + W[I];
        uint64_t S0 = RotR64(A, 28) ^ RotR64(A, 34) ^ RotR64(A, 39);
        uint64_t Maj = (A & B) ^ (A & C) ^ (B & C);
        uint64_t T2 = S0 + Maj;
        HH = G; G = F; F = E; E = D + T1; D = C; C = B; B = A; A = T1 + T2;
    }
    H[0]+=A; H[1]+=B; H[2]+=C; H[3]+=D; H[4]+=E; H[5]+=F; H[6]+=G; H[7]+=HH;
}

void Sha512Compute(const uint8_t* Data, uint64_t Len, uint8_t Out[64]) {
    uint64_t H[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    uint64_t Off = 0;
    while (Len - Off >= 128) { Sha512Block(H, Data + Off); Off += 128; }
    uint8_t Tail[256]{};
    const size_t Rem = (size_t)(Len - Off);
    if (Rem > 0) memcpy(Tail, Data + Off, Rem);
    Tail[Rem] = 0x80u;
    const size_t PadLen = (Rem < 112) ? 128u : 256u;
    StoreBe64(Tail + PadLen - 16, 0ULL);
    StoreBe64(Tail + PadLen - 8, Len * 8ULL);
    Sha512Block(H, Tail);
    if (PadLen == 256u) Sha512Block(H, Tail + 128);
    for (int I = 0; I < 8; ++I) StoreBe64(Out + I * 8, H[I]);
}

enum class HashKind : uint8_t { Sha1Buf, Sha256Buf, Sha512Buf, Sha256U64 };
enum class EntryState : uint8_t { Candidate, Verifying, Verified, Disabled };

struct HashEntry {
    HashKind Kind = HashKind::Sha256Buf;
    EntryState State = EntryState::Candidate;
    uint64_t EntryVa = 0;
    uint64_t ImageBase = 0;
    uc_hook EntryHook = 0;
    uc_hook VerifyRetHook = 0;
    uint64_t VerifyRetVa = 0;
    uint64_t VerifyOutVa = 0;
    std::array<uint8_t, 64> ExpectedDigest{};
    std::atomic<uint64_t> Hits{0};
};

const char* KindName(HashKind K) {
    switch (K) {
    case HashKind::Sha1Buf:   return "SHA-1";
    case HashKind::Sha256Buf: return "SHA-256";
    case HashKind::Sha512Buf: return "SHA-512";
    case HashKind::Sha256U64: return "SHA-256(u64)";
    }
    return "hash";
}

uint32_t KindDigestLen(HashKind K) {
    switch (K) {
    case HashKind::Sha1Buf:   return 20u;
    case HashKind::Sha256Buf: return 32u;
    case HashKind::Sha512Buf: return 64u;
    case HashKind::Sha256U64: return 32u;
    }
    return 0u;
}

std::mutex gHashMu;
std::vector<std::unique_ptr<HashEntry>> gEntries;
uc_engine* gInstalledUc = nullptr;

bool ReadGuestBytesFast(uc_engine* Uc, uint64_t Va, uint8_t* Dst, uint64_t Len) {
    if (!Va || Len == 0) return Len == 0;
    uint64_t Base = 0, Sz = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Va, Base, Host, Sz) && Host &&
        Va >= Base && Len <= (Base + Sz - Va)) {
        memcpy(Dst, static_cast<const uint8_t*>(Host) + (Va - Base), (size_t)Len);
        return true;
    }
    return uc_mem_read(Uc, Va, Dst, (size_t)Len) == UC_ERR_OK;
}

bool WriteGuestBytesFast(uc_engine* Uc, uint64_t Va, const uint8_t* Src, uint32_t Len) {
    if (!Va || Len == 0) return false;
    uint64_t Base = 0, Sz = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Va, Base, Host, Sz) && Host &&
        Va >= Base && (uint64_t)Len <= (Base + Sz - Va)) {
        memcpy(static_cast<uint8_t*>(Host) + (Va - Base), Src, Len);
        return true;
    }
    return uc_mem_write(Uc, Va, Src, Len) == UC_ERR_OK;
}

bool ComputeForCall(uc_engine* Uc, HashKind Kind, uint64_t Rcx, uint64_t Rdx, uint64_t R8,
                    uint64_t& OutPtr, std::array<uint8_t, 64>& Digest) {
    if (Kind == HashKind::Sha256U64) {
        if (!Rdx) return false;
        uint8_t Le[8];
        memcpy(Le, &Rcx, 8);
        Sha256Compute(Le, 8, Digest.data());
        OutPtr = Rdx;
        return true;
    }
    if (!R8 || Rdx > (16ULL * 1024ULL * 1024ULL)) return false;
    OutPtr = R8;
    uint8_t StackBuf[4096];
    std::vector<uint8_t> HeapBuf;
    const uint8_t* DataPtr = StackBuf;
    if (Rdx > 0) {
        uint64_t Base = 0, Sz = 0;
        void* Host = nullptr;
        if (UnicornMem::FindAllocation(Rcx, Base, Host, Sz) && Host &&
            Rcx >= Base && Rdx <= (Base + Sz - Rcx)) {
            DataPtr = static_cast<const uint8_t*>(Host) + (Rcx - Base);
        } else if (Rdx <= sizeof(StackBuf)) {
            if (uc_mem_read(Uc, Rcx, StackBuf, (size_t)Rdx) != UC_ERR_OK) return false;
            DataPtr = StackBuf;
        } else {
            HeapBuf.resize((size_t)Rdx);
            if (uc_mem_read(Uc, Rcx, HeapBuf.data(), (size_t)Rdx) != UC_ERR_OK) return false;
            DataPtr = HeapBuf.data();
        }
    }
    if (Kind == HashKind::Sha1Buf)        Sha1Compute(DataPtr, Rdx, Digest.data());
    else if (Kind == HashKind::Sha256Buf) Sha256Compute(DataPtr, Rdx, Digest.data());
    else if (Kind == HashKind::Sha512Buf) Sha512Compute(DataPtr, Rdx, Digest.data());
    return true;
}

void OnVerifyReturn(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    (void)Size;
    auto* E = static_cast<HashEntry*>(UserData);
    if (!E || E->State != EntryState::Verifying || Addr != E->VerifyRetVa) return;
    const uint32_t Dlen = KindDigestLen(E->Kind);
    uint8_t Got[64]{};
    bool Match = ReadGuestBytesFast(Uc, E->VerifyOutVa, Got, Dlen) &&
                 (memcmp(Got, E->ExpectedDigest.data(), Dlen) == 0);
    if (E->VerifyRetHook) {
        uc_hook_del(Uc, E->VerifyRetHook);
        E->VerifyRetHook = 0;
    }
    if (Match) {
        E->State = EntryState::Verified;
        Logger::Log("{GRN}HashFastpath: verified %s at drv+0x%llx (bit-exact){RESET}\n",
            KindName(E->Kind), (unsigned long long)(E->EntryVa - E->ImageBase));
    } else {
        E->State = EntryState::Disabled;
        if (E->EntryHook) {
            uc_hook_del(Uc, E->EntryHook);
            E->EntryHook = 0;
        }
        Logger::Log("{YEL}HashFastpath: disabled %s candidate at drv+0x%llx (digest mismatch){RESET}\n",
            KindName(E->Kind), (unsigned long long)(E->EntryVa - E->ImageBase));
    }
}

void OnHashEntry(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    (void)Addr; (void)Size;
    auto* E = static_cast<HashEntry*>(UserData);
    if (!E || E->State == EntryState::Disabled || E->State == EntryState::Verifying) return;
    uint64_t Rcx = 0, Rdx = 0, R8 = 0, Rsp = 0;
    if (E->Kind != HashKind::Sha256U64) {
        static int RegIds[4] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_RSP };
        void* RegVals[4] = { &Rcx, &Rdx, &R8, &Rsp };
        uc_reg_read_batch(Uc, RegIds, RegVals, 4);
    } else {
        static int RegIds[3] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP };
        void* RegVals[3] = { &Rcx, &Rdx, &Rsp };
        uc_reg_read_batch(Uc, RegIds, RegVals, 3);
    }
    uint64_t RetAddr = 0;
    if (!ReadGuestBytesFast(Uc, Rsp, reinterpret_cast<uint8_t*>(&RetAddr), 8) || !RetAddr) return;

    uint64_t OutPtr = 0;
    std::array<uint8_t, 64> Digest{};
    if (!ComputeForCall(Uc, E->Kind, Rcx, Rdx, R8, OutPtr, Digest)) return;

    if (E->State == EntryState::Candidate) {
        E->VerifyRetVa = RetAddr;
        E->VerifyOutVa = OutPtr;
        E->ExpectedDigest = Digest;
        uc_hook RetHk = 0;
        if (uc_hook_add(Uc, &RetHk, UC_HOOK_CODE, (void*)OnVerifyReturn, E, RetAddr, RetAddr) == UC_ERR_OK) {
            E->VerifyRetHook = RetHk;
            E->State = EntryState::Verifying;
        }
        return; // Execute call #1 natively to verify bit-exact parity.
    }

    // Verified: emit digest directly and return to caller.
    if (!WriteGuestBytesFast(Uc, OutPtr, Digest.data(), KindDigestLen(E->Kind))) return;
    E->Hits.fetch_add(1, std::memory_order_relaxed);
    uint64_t NewRsp = Rsp + 8ULL;
    uc_reg_write(Uc, UC_X86_REG_RSP, &NewRsp);
    auto& Resume = UnicornEmu::GetPendingSehResume();
    Resume.Active = true;
    Resume.TargetRip = RetAddr;
    Resume.ResetCpuOldException = false;
    Resume.FlushTbBeforeResume = false;
    uc_emu_stop(Uc);
}

bool ContainsBytes(const uint8_t* Buf, size_t Len, const uint8_t* Pat, size_t PatLen) {
    if (PatLen == 0 || Len < PatLen) return false;
    return std::search(Buf, Buf + Len, Pat, Pat + PatLen) != (Buf + Len);
}

bool FindU32(const uint8_t* Buf, size_t Len, uint32_t Val) {
    uint8_t P[4];
    memcpy(P, &Val, 4);
    return ContainsBytes(Buf, Len, P, 4);
}

bool FindU64(const uint8_t* Buf, size_t Len, uint64_t Val) {
    uint8_t P[8];
    memcpy(P, &Val, 8);
    return ContainsBytes(Buf, Len, P, 8);
}

bool IsStandardPrologue(const uint8_t* P, size_t Rem) {
    if (Rem >= 3 && P[0] == 0x48 && P[1] == 0x8B && P[2] == 0xC4) return true; // mov rax, rsp
    if (Rem >= 4 && P[0] == 0x41 && P[1] == 0x57 && P[2] == 0x41 && P[3] == 0x56) return true; // push r15; push r14
    return false;
}

bool HasEntryVa(uint64_t Va) {
    for (const auto& E : gEntries) {
        if (E->EntryVa == Va) return true;
    }
    return false;
}

void RegisterCandidate(uc_engine* Uc, uint64_t ImageBase, uint64_t EntryVa, HashKind Kind) {
    if (HasEntryVa(EntryVa) || gEntries.size() >= 32) return;
    auto E = std::make_unique<HashEntry>();
    E->Kind = Kind;
    E->State = EntryState::Candidate;
    E->EntryVa = EntryVa;
    E->ImageBase = ImageBase;
    uc_hook Hk = 0;
    if (uc_hook_add(Uc, &Hk, UC_HOOK_CODE, (void*)OnHashEntry, E.get(), EntryVa, EntryVa) == UC_ERR_OK) {
        E->EntryHook = Hk;
        Logger::Log("{CYN}HashFastpath: candidate %s at drv+0x%llx{RESET}\n",
            KindName(Kind), (unsigned long long)(EntryVa - ImageBase));
        gEntries.push_back(std::move(E));
    }
}

void ScanSpan(uc_engine* Uc, uint64_t ImageBase, uint64_t SpanVa, const uint8_t* Buf, size_t Len) {
    static const uint8_t kSha1H0[4]   = { 0x01, 0x23, 0x45, 0x67 };
    static const uint8_t kSha256H0[4] = { 0x67, 0xe6, 0x09, 0x6a };
    static const uint8_t kSha512H0[8] = { 0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a };

    for (size_t Off = 0; Off + 16 < Len; ++Off) {
        if (Buf[Off] == kSha1H0[0] && memcmp(Buf + Off, kSha1H0, 4) == 0) {
            const size_t WinLo = (Off > 16) ? Off - 16 : 0;
            const size_t WinHi = (std::min)(Len, Off + 64);
            if (FindU32(Buf + WinLo, WinHi - WinLo, 0xEFCDAB89u) &&
                FindU32(Buf + WinLo, WinHi - WinLo, 0x98BADCFEu) &&
                FindU32(Buf + WinLo, WinHi - WinLo, 0x10325476u)) {
                size_t BackLo = (Off > 96) ? Off - 96 : 0;
                for (size_t P = Off; P > BackLo; --P) {
                    if (IsStandardPrologue(Buf + P - 1, Len - (P - 1))) {
                        RegisterCandidate(Uc, ImageBase, SpanVa + (P - 1), HashKind::Sha1Buf);
                        break;
                    }
                }
            }
        }
        if (Buf[Off] == kSha256H0[0] && memcmp(Buf + Off, kSha256H0, 4) == 0) {
            const size_t WinLo = (Off > 16) ? Off - 16 : 0;
            const size_t WinHi = (std::min)(Len, Off + 64);
            if (FindU32(Buf + WinLo, WinHi - WinLo, 0xBB67AE85u) &&
                FindU32(Buf + WinLo, WinHi - WinLo, 0x3C6EF372u) &&
                FindU32(Buf + WinLo, WinHi - WinLo, 0xA54FF53Au)) {
                // Distinguish Sha256Buf (IV in prologue) vs Sha256U64 (0x80000000 pad before IV).
                const size_t PadLo = (Off > 256) ? Off - 256 : 0;
                bool LooksU64 = FindU32(Buf + PadLo, Off - PadLo, 0x80000000u);
                if (LooksU64) {
                    const size_t BackLo = (Off > 360) ? Off - 360 : 0;
                    for (size_t P = Off; P > BackLo; --P) {
                        size_t I = P - 1;
                        if (I + 4 <= Len && Buf[I] == 0x41 && Buf[I + 1] == 0x57 && Buf[I + 2] == 0x41 && Buf[I + 3] == 0x56) {
                            RegisterCandidate(Uc, ImageBase, SpanVa + I, HashKind::Sha256U64);
                            break;
                        }
                    }
                } else {
                    const size_t BackLo = (Off > 96) ? Off - 96 : 0;
                    for (size_t P = Off; P > BackLo; --P) {
                        if (IsStandardPrologue(Buf + P - 1, Len - (P - 1))) {
                            RegisterCandidate(Uc, ImageBase, SpanVa + (P - 1), HashKind::Sha256Buf);
                            break;
                        }
                    }
                }
            }
        }
        if (Buf[Off] == kSha512H0[0] && memcmp(Buf + Off, kSha512H0, 8) == 0) {
            const size_t WinLo = (Off > 48) ? Off - 48 : 0;
            const size_t WinHi = (std::min)(Len, Off + 96);
            if (FindU64(Buf + WinLo, WinHi - WinLo, 0xA54FF53A5F1D36F1ULL) &&
                FindU64(Buf + WinLo, WinHi - WinLo, 0x5BE0CD19137E2179ULL)) {
                const size_t BackLo = (Off > 112) ? Off - 112 : 0;
                for (size_t P = Off; P > BackLo; --P) {
                    if (IsStandardPrologue(Buf + P - 1, Len - (P - 1))) {
                        RegisterCandidate(Uc, ImageBase, SpanVa + (P - 1), HashKind::Sha512Buf);
                        break;
                    }
                }
            }
        }
    }
}

} // namespace

void Reset() {
    std::lock_guard<std::mutex> Lock(gHashMu);
    if (gInstalledUc) {
        for (auto& E : gEntries) {
            if (E->VerifyRetHook) { uc_hook_del(gInstalledUc, E->VerifyRetHook); E->VerifyRetHook = 0; }
            if (E->EntryHook) { uc_hook_del(gInstalledUc, E->EntryHook); E->EntryHook = 0; }
        }
    }
    gEntries.clear();
    gInstalledUc = nullptr;
}

void ScanAndInstall(uc_engine* Uc, uint64_t ImageBase, uint64_t ImageSize) {
    if (!Uc || !ImageBase || ImageSize == 0) return;
    Reset();
    std::lock_guard<std::mutex> Lock(gHashMu);
    gInstalledUc = Uc;
    const uint64_t EndVa = ImageBase + ImageSize;
    std::vector<std::pair<uint64_t, uint64_t>> ExecRanges;
    uint8_t Hdr[0x1000] = {};
    if (ReadGuestBytesFast(Uc, ImageBase, Hdr, sizeof(Hdr)) &&
        Hdr[0] == 'M' && Hdr[1] == 'Z') {
        uint32_t PeOff = 0;
        memcpy(&PeOff, Hdr + 0x3C, 4);
        if (PeOff + 0x18 + 0x70 <= sizeof(Hdr) && memcmp(Hdr + PeOff, "PE\0\0", 4) == 0) {
            uint16_t NumSecs = 0, OptSz = 0;
            memcpy(&NumSecs, Hdr + PeOff + 6, 2);
            memcpy(&OptSz, Hdr + PeOff + 20, 2);
            const size_t SecTbl = (size_t)PeOff + 0x18u + OptSz;
            for (uint16_t S = 0; S < NumSecs && SecTbl + (size_t)(S + 1) * 40u <= sizeof(Hdr); ++S) {
                const uint8_t* Sh = Hdr + SecTbl + (size_t)S * 40u;
                uint32_t VirtSz = 0, VirtAddr = 0, RawSz = 0, Chars = 0;
                memcpy(&VirtSz, Sh + 8, 4);
                memcpy(&VirtAddr, Sh + 12, 4);
                memcpy(&RawSz, Sh + 16, 4);
                memcpy(&Chars, Sh + 36, 4);
                if ((Chars & 0x20000000u) == 0u) continue;
                const uint64_t Span = (VirtSz > RawSz) ? VirtSz : RawSz;
                if (Span > 0) ExecRanges.emplace_back(ImageBase + VirtAddr, (std::min)(EndVa, ImageBase + VirtAddr + Span));
            }
        }
    }
    if (ExecRanges.empty()) {
        ExecRanges.emplace_back(ImageBase, EndVa);
    }
    for (const auto& Range : ExecRanges) {
        uint64_t Cur = Range.first;
        while (Cur < Range.second) {
            uint64_t Base = 0, Sz = 0;
            void* Host = nullptr;
            if (UnicornMem::FindAllocation(Cur, Base, Host, Sz) && Host && Sz > 0) {
                uint64_t SpanEnd = (std::min)(Range.second, Base + Sz);
                if (SpanEnd > Cur) {
                    ScanSpan(Uc, ImageBase, Cur, static_cast<const uint8_t*>(Host) + (Cur - Base), (size_t)(SpanEnd - Cur));
                    Cur = SpanEnd;
                    continue;
                }
            }
            Cur += 0x1000ULL;
        }
    }
}

void LogStats() {
    std::lock_guard<std::mutex> Lock(gHashMu);
    for (const auto& E : gEntries) {
        Logger::Log("{CYN}HashFastpath stats: %s drv+0x%llx state=%d hits=%llu{RESET}\n",
            KindName(E->Kind),
            (unsigned long long)(E->EntryVa - E->ImageBase),
            (int)E->State,
            (unsigned long long)E->Hits.load(std::memory_order_relaxed));
    }
}

} // namespace HashFastpath
