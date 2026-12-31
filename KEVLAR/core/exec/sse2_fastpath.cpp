#include "core/exec/sse2_fastpath.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/unicorn_memory.h"

#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <emmintrin.h>
#include <tmmintrin.h>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace Sse2Fastpath {

namespace {

enum class OpKind : uint8_t {
    Cvtdq2pd,
    Packsswb,
    Packuswb,
    Paddb,
    Paddsb,
    Paddusb,
    Pand,
    Pandn,
    Pavgb,
    Pcmpeqb,
    Pcmpgtb,
    Pmaddwd,
    Pmaxsw,
    Pmaxub,
    Pminsw,
    Pminub,
    Pmulhuw,
    Pmulhw,
    Pmullw,
    Pmuludq,
    Por,
    Psadbw,
    Psubb,
    Psubsb,
    Psubusb,
    Punpckhbw,
    Punpcklbw,
    Pxor,
    Pshufd,
    Pshufhw,
    Pshuflw,
    Shufps,
    Pslldq,
    Psrldq,
    PsllwImm,
    PsrawImm,
    PsrlwImm,
    PsllwSrc,
    PsrawSrc,
    PsrlwSrc,
};

enum class SrcKind : uint8_t {
    None,
    Xmm,
    Mem128,
    Mem64,
    Imm8,
};

struct Sse2Op {
    OpKind Kind;
    SrcKind Src;
    uint8_t DstReg;
    uint8_t SrcReg;
    uint8_t Imm;
    uint8_t Reserved[3];
    int32_t Disp;
};

struct Sse2Region {
    uint64_t StartVa = 0;
    uint64_t EndVa = 0;
    int BaseUcReg = -1;
    ZydisRegister BaseZydisReg = ZYDIS_REGISTER_NONE;
    int32_t MinDisp = (std::numeric_limits<int32_t>::max)();
    int32_t MaxDisp = (std::numeric_limits<int32_t>::min)();
    int MaxXmmUsed = -1;
    std::vector<Sse2Op> Ops;
    // Maps (Va - StartVa) -> index into Ops (or Ops.size() for trailing NOPs).
    std::unordered_map<uint32_t, uint32_t> EntryOffsetToIdx;
};

constexpr size_t kMinRunInsns = 64;
constexpr size_t kMaxScanInsns = 1000000;
constexpr size_t kMaxNegCacheEntries = 262144;
constexpr size_t kMaxRegions = 64;

struct ThreadState {
    uc_engine* LastUc = nullptr;
    std::vector<Sse2Region> Regions;
    std::unordered_set<uint64_t> NegativeCache;
};

thread_local ThreadState gState;

int ZydisGpr64ToUc(ZydisRegister R) {
    switch (R) {
    case ZYDIS_REGISTER_RAX: return UC_X86_REG_RAX;
    case ZYDIS_REGISTER_RBX: return UC_X86_REG_RBX;
    case ZYDIS_REGISTER_RCX: return UC_X86_REG_RCX;
    case ZYDIS_REGISTER_RDX: return UC_X86_REG_RDX;
    case ZYDIS_REGISTER_RSI: return UC_X86_REG_RSI;
    case ZYDIS_REGISTER_RDI: return UC_X86_REG_RDI;
    case ZYDIS_REGISTER_RBP: return UC_X86_REG_RBP;
    case ZYDIS_REGISTER_RSP: return UC_X86_REG_RSP;
    case ZYDIS_REGISTER_R8:  return UC_X86_REG_R8;
    case ZYDIS_REGISTER_R9:  return UC_X86_REG_R9;
    case ZYDIS_REGISTER_R10: return UC_X86_REG_R10;
    case ZYDIS_REGISTER_R11: return UC_X86_REG_R11;
    case ZYDIS_REGISTER_R12: return UC_X86_REG_R12;
    case ZYDIS_REGISTER_R13: return UC_X86_REG_R13;
    case ZYDIS_REGISTER_R14: return UC_X86_REG_R14;
    case ZYDIS_REGISTER_R15: return UC_X86_REG_R15;
    default: return -1;
    }
}

int ZydisXmmToIdx(ZydisRegister R) {
    if (R >= ZYDIS_REGISTER_XMM0 && R <= ZYDIS_REGISTER_XMM15) {
        return static_cast<int>(R - ZYDIS_REGISTER_XMM0);
    }
    return -1;
}

bool TryDecodeBinaryAluKind(ZydisMnemonic M, OpKind& Out) {
    switch (M) {
    case ZYDIS_MNEMONIC_CVTDQ2PD:  Out = OpKind::Cvtdq2pd;  return true;
    case ZYDIS_MNEMONIC_PACKSSWB:  Out = OpKind::Packsswb;  return true;
    case ZYDIS_MNEMONIC_PACKUSWB:  Out = OpKind::Packuswb;  return true;
    case ZYDIS_MNEMONIC_PADDB:     Out = OpKind::Paddb;     return true;
    case ZYDIS_MNEMONIC_PADDSB:    Out = OpKind::Paddsb;    return true;
    case ZYDIS_MNEMONIC_PADDUSB:   Out = OpKind::Paddusb;   return true;
    case ZYDIS_MNEMONIC_PAND:      Out = OpKind::Pand;      return true;
    case ZYDIS_MNEMONIC_PANDN:     Out = OpKind::Pandn;     return true;
    case ZYDIS_MNEMONIC_PAVGB:     Out = OpKind::Pavgb;     return true;
    case ZYDIS_MNEMONIC_PCMPEQB:   Out = OpKind::Pcmpeqb;   return true;
    case ZYDIS_MNEMONIC_PCMPGTB:   Out = OpKind::Pcmpgtb;   return true;
    case ZYDIS_MNEMONIC_PMADDWD:   Out = OpKind::Pmaddwd;   return true;
    case ZYDIS_MNEMONIC_PMAXSW:    Out = OpKind::Pmaxsw;    return true;
    case ZYDIS_MNEMONIC_PMAXUB:    Out = OpKind::Pmaxub;    return true;
    case ZYDIS_MNEMONIC_PMINSW:    Out = OpKind::Pminsw;    return true;
    case ZYDIS_MNEMONIC_PMINUB:    Out = OpKind::Pminub;    return true;
    case ZYDIS_MNEMONIC_PMULHUW:   Out = OpKind::Pmulhuw;   return true;
    case ZYDIS_MNEMONIC_PMULHW:    Out = OpKind::Pmulhw;    return true;
    case ZYDIS_MNEMONIC_PMULLW:    Out = OpKind::Pmullw;    return true;
    case ZYDIS_MNEMONIC_PMULUDQ:   Out = OpKind::Pmuludq;   return true;
    case ZYDIS_MNEMONIC_POR:       Out = OpKind::Por;       return true;
    case ZYDIS_MNEMONIC_PSADBW:    Out = OpKind::Psadbw;    return true;
    case ZYDIS_MNEMONIC_PSUBB:     Out = OpKind::Psubb;     return true;
    case ZYDIS_MNEMONIC_PSUBSB:    Out = OpKind::Psubsb;    return true;
    case ZYDIS_MNEMONIC_PSUBUSB:   Out = OpKind::Psubusb;   return true;
    case ZYDIS_MNEMONIC_PUNPCKHBW: Out = OpKind::Punpckhbw; return true;
    case ZYDIS_MNEMONIC_PUNPCKLBW: Out = OpKind::Punpcklbw; return true;
    case ZYDIS_MNEMONIC_PXOR:      Out = OpKind::Pxor;      return true;
    default: return false;
    }
}

bool TryDecodeShuffleKind(ZydisMnemonic M, OpKind& Out) {
    switch (M) {
    case ZYDIS_MNEMONIC_PSHUFD:  Out = OpKind::Pshufd;  return true;
    case ZYDIS_MNEMONIC_PSHUFHW: Out = OpKind::Pshufhw; return true;
    case ZYDIS_MNEMONIC_PSHUFLW: Out = OpKind::Pshuflw; return true;
    case ZYDIS_MNEMONIC_SHUFPS:  Out = OpKind::Shufps;  return true;
    default: return false;
    }
}

bool TryParseSrcXmmOrMem(
    const ZydisDecodedOperand& Op,
    bool IsMem64,
    ZydisRegister& InOutBaseZydis,
    int& InOutBaseUc,
    int32_t& InOutMinDisp,
    int32_t& InOutMaxDisp,
    int& InOutMaxXmm,
    Sse2Op& OutOp)
{
    if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int Idx = ZydisXmmToIdx(Op.reg.value);
        if (Idx < 0) return false;
        OutOp.Src = SrcKind::Xmm;
        OutOp.SrcReg = static_cast<uint8_t>(Idx);
        InOutMaxXmm = (std::max)(InOutMaxXmm, Idx);
        return true;
    }
    if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        if (Op.mem.type != ZYDIS_MEMOP_TYPE_MEM) return false;
        if (Op.mem.segment != ZYDIS_REGISTER_DS && Op.mem.segment != ZYDIS_REGISTER_NONE) return false;
        if (Op.mem.index != ZYDIS_REGISTER_NONE || Op.mem.scale != 0) return false;
        int UcReg = ZydisGpr64ToUc(Op.mem.base);
        if (UcReg < 0) return false;
        if (InOutBaseZydis == ZYDIS_REGISTER_NONE) {
            InOutBaseZydis = Op.mem.base;
            InOutBaseUc = UcReg;
        } else if (InOutBaseZydis != Op.mem.base) {
            return false;
        }
        int64_t Disp64 = Op.mem.disp.has_displacement ? Op.mem.disp.value : 0;
        if (Disp64 < (std::numeric_limits<int32_t>::min)() || Disp64 > (std::numeric_limits<int32_t>::max)())
            return false;
        int32_t Disp = static_cast<int32_t>(Disp64);
        int32_t EndOff = IsMem64 ? 7 : 15;
        if (static_cast<int64_t>(Disp) + EndOff > (std::numeric_limits<int32_t>::max)())
            return false;
        OutOp.Src = IsMem64 ? SrcKind::Mem64 : SrcKind::Mem128;
        OutOp.Disp = Disp;
        InOutMinDisp = (std::min)(InOutMinDisp, Disp);
        InOutMaxDisp = (std::max)(InOutMaxDisp, Disp + EndOff);
        return true;
    }
    return false;
}

bool TryDecodeOne(
    const ZydisDecodedInstruction& Insn,
    const ZydisDecodedOperand* Ops,
    ZydisRegister& InOutBaseZydis,
    int& InOutBaseUc,
    int32_t& InOutMinDisp,
    int32_t& InOutMaxDisp,
    int& InOutMaxXmm,
    Sse2Op& OutOp,
    bool& OutIsNop)
{
    OutIsNop = false;
    OutOp = {};
    if (Insn.mnemonic == ZYDIS_MNEMONIC_NOP) {
        OutIsNop = true;
        return true;
    }
    if (Insn.operand_count_visible < 2) return false;
    if (Ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    int DstIdx = ZydisXmmToIdx(Ops[0].reg.value);
    if (DstIdx < 0) return false;
    OutOp.DstReg = static_cast<uint8_t>(DstIdx);
    InOutMaxXmm = (std::max)(InOutMaxXmm, DstIdx);

    OpKind Kind;
    if (TryDecodeBinaryAluKind(Insn.mnemonic, Kind)) {
        if (Insn.operand_count_visible != 2) return false;
        bool IsMem64 = (Kind == OpKind::Cvtdq2pd);
        OutOp.Kind = Kind;
        return TryParseSrcXmmOrMem(
            Ops[1], IsMem64, InOutBaseZydis, InOutBaseUc,
            InOutMinDisp, InOutMaxDisp, InOutMaxXmm, OutOp);
    }
    if (TryDecodeShuffleKind(Insn.mnemonic, Kind)) {
        if (Insn.operand_count_visible != 3) return false;
        if (Ops[2].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        OutOp.Kind = Kind;
        OutOp.Imm = static_cast<uint8_t>(Ops[2].imm.value.u & 0xFFu);
        return TryParseSrcXmmOrMem(
            Ops[1], false, InOutBaseZydis, InOutBaseUc,
            InOutMinDisp, InOutMaxDisp, InOutMaxXmm, OutOp);
    }
    if (Insn.mnemonic == ZYDIS_MNEMONIC_PSLLDQ || Insn.mnemonic == ZYDIS_MNEMONIC_PSRLDQ) {
        if (Insn.operand_count_visible != 2 || Ops[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
        OutOp.Kind = (Insn.mnemonic == ZYDIS_MNEMONIC_PSLLDQ) ? OpKind::Pslldq : OpKind::Psrldq;
        OutOp.Src = SrcKind::Imm8;
        OutOp.Imm = static_cast<uint8_t>(Ops[1].imm.value.u & 0xFFu);
        return true;
    }
    if (Insn.mnemonic == ZYDIS_MNEMONIC_PSLLW ||
        Insn.mnemonic == ZYDIS_MNEMONIC_PSRAW ||
        Insn.mnemonic == ZYDIS_MNEMONIC_PSRLW) {
        if (Insn.operand_count_visible != 2) return false;
        if (Ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            OutOp.Kind = (Insn.mnemonic == ZYDIS_MNEMONIC_PSLLW) ? OpKind::PsllwImm
                       : (Insn.mnemonic == ZYDIS_MNEMONIC_PSRAW) ? OpKind::PsrawImm
                                                                  : OpKind::PsrlwImm;
            OutOp.Src = SrcKind::Imm8;
            OutOp.Imm = static_cast<uint8_t>(Ops[1].imm.value.u & 0xFFu);
            return true;
        }
        OutOp.Kind = (Insn.mnemonic == ZYDIS_MNEMONIC_PSLLW) ? OpKind::PsllwSrc
                   : (Insn.mnemonic == ZYDIS_MNEMONIC_PSRAW) ? OpKind::PsrawSrc
                                                              : OpKind::PsrlwSrc;
        return TryParseSrcXmmOrMem(
            Ops[1], false, InOutBaseZydis, InOutBaseUc,
            InOutMinDisp, InOutMaxDisp, InOutMaxXmm, OutOp);
    }
    return false;
}

inline __m128i ExecSlli128(__m128i V, uint8_t Imm) {
    switch (Imm) {
    case 0:  return V;
    case 1:  return _mm_slli_si128(V, 1);
    case 2:  return _mm_slli_si128(V, 2);
    case 3:  return _mm_slli_si128(V, 3);
    case 4:  return _mm_slli_si128(V, 4);
    case 5:  return _mm_slli_si128(V, 5);
    case 6:  return _mm_slli_si128(V, 6);
    case 7:  return _mm_slli_si128(V, 7);
    case 8:  return _mm_slli_si128(V, 8);
    case 9:  return _mm_slli_si128(V, 9);
    case 10: return _mm_slli_si128(V, 10);
    case 11: return _mm_slli_si128(V, 11);
    case 12: return _mm_slli_si128(V, 12);
    case 13: return _mm_slli_si128(V, 13);
    case 14: return _mm_slli_si128(V, 14);
    case 15: return _mm_slli_si128(V, 15);
    default: return _mm_setzero_si128();
    }
}

inline __m128i ExecSrli128(__m128i V, uint8_t Imm) {
    switch (Imm) {
    case 0:  return V;
    case 1:  return _mm_srli_si128(V, 1);
    case 2:  return _mm_srli_si128(V, 2);
    case 3:  return _mm_srli_si128(V, 3);
    case 4:  return _mm_srli_si128(V, 4);
    case 5:  return _mm_srli_si128(V, 5);
    case 6:  return _mm_srli_si128(V, 6);
    case 7:  return _mm_srli_si128(V, 7);
    case 8:  return _mm_srli_si128(V, 8);
    case 9:  return _mm_srli_si128(V, 9);
    case 10: return _mm_srli_si128(V, 10);
    case 11: return _mm_srli_si128(V, 11);
    case 12: return _mm_srli_si128(V, 12);
    case 13: return _mm_srli_si128(V, 13);
    case 14: return _mm_srli_si128(V, 14);
    case 15: return _mm_srli_si128(V, 15);
    default: return _mm_setzero_si128();
    }
}

inline __m128i ExecPshufd(__m128i S, uint8_t Imm) {
    static const std::array<__m128i, 256> kMasks = []() {
        std::array<__m128i, 256> T{};
        for (int I = 0; I < 256; ++I) {
            uint8_t M[16];
            for (int D = 0; D < 4; ++D) {
                uint8_t Sel = static_cast<uint8_t>((I >> (D * 2)) & 3u);
                M[D * 4 + 0] = Sel * 4 + 0;
                M[D * 4 + 1] = Sel * 4 + 1;
                M[D * 4 + 2] = Sel * 4 + 2;
                M[D * 4 + 3] = Sel * 4 + 3;
            }
            std::memcpy(&T[I], M, 16);
        }
        return T;
    }();
    return _mm_shuffle_epi8(S, kMasks[Imm]);
}

inline __m128i ExecPshufhw(__m128i S, uint8_t Imm) {
    static const std::array<__m128i, 256> kMasks = []() {
        std::array<__m128i, 256> T{};
        for (int I = 0; I < 256; ++I) {
            uint8_t M[16] = { 0, 1, 2, 3, 4, 5, 6, 7 };
            for (int W = 0; W < 4; ++W) {
                uint8_t Sel = static_cast<uint8_t>(4 + ((I >> (W * 2)) & 3u));
                M[8 + W * 2 + 0] = Sel * 2 + 0;
                M[8 + W * 2 + 1] = Sel * 2 + 1;
            }
            std::memcpy(&T[I], M, 16);
        }
        return T;
    }();
    return _mm_shuffle_epi8(S, kMasks[Imm]);
}

inline __m128i ExecPshuflw(__m128i S, uint8_t Imm) {
    static const std::array<__m128i, 256> kMasks = []() {
        std::array<__m128i, 256> T{};
        for (int I = 0; I < 256; ++I) {
            uint8_t M[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
            for (int W = 0; W < 4; ++W) {
                uint8_t Sel = static_cast<uint8_t>((I >> (W * 2)) & 3u);
                M[W * 2 + 0] = Sel * 2 + 0;
                M[W * 2 + 1] = Sel * 2 + 1;
            }
            std::memcpy(&T[I], M, 16);
        }
        return T;
    }();
    return _mm_shuffle_epi8(S, kMasks[Imm]);
}

inline __m128i ExecShufps(__m128i D, __m128i S, uint8_t Imm) {
    uint32_t A[4], B[4], Out[4];
    std::memcpy(A, &D, 16);
    std::memcpy(B, &S, 16);
    Out[0] = A[Imm & 3u];
    Out[1] = A[(Imm >> 2) & 3u];
    Out[2] = B[(Imm >> 4) & 3u];
    Out[3] = B[(Imm >> 6) & 3u];
    __m128i R;
    std::memcpy(&R, Out, 16);
    return R;
}

bool ExecuteRegion(
    uc_engine* Uc,
    const Sse2Region& Reg,
    uint32_t StartIdx,
    uint64_t& OutNextRip,
    uint32_t& OutInsns)
{
    const uint8_t* BaseHost = nullptr;
    if (Reg.BaseUcReg >= 0) {
        uint64_t BaseVal = 0;
        if (uc_reg_read(Uc, Reg.BaseUcReg, &BaseVal) != UC_ERR_OK) return false;
        uint64_t LoVa = BaseVal + static_cast<int64_t>(Reg.MinDisp);
        uint64_t HiVa = BaseVal + static_cast<int64_t>(Reg.MaxDisp);
        uint8_t* LoHost = static_cast<uint8_t*>(UnicornMem::UcToHost(LoVa));
        uint8_t* HiHost = static_cast<uint8_t*>(UnicornMem::UcToHost(HiVa));
        if (!LoHost || !HiHost) return false;
        if (static_cast<uint64_t>(HiHost - LoHost) != (HiVa - LoVa)) return false;
        BaseHost = LoHost - static_cast<int64_t>(Reg.MinDisp);
    }

    if (Reg.MaxXmmUsed < 0 || Reg.MaxXmmUsed >= 16) return false;
    static int kXmmRegIds[16] = {
        UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
        UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
        UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
        UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15
    };
    alignas(16) __m128i Xmm[16];
    void* XmmPtrs[16];
    const int XmmCount = Reg.MaxXmmUsed + 1;
    for (int I = 0; I < XmmCount; ++I) XmmPtrs[I] = &Xmm[I];
    if (uc_reg_read_batch(Uc, kXmmRegIds, XmmPtrs, XmmCount) != UC_ERR_OK) return false;

    const size_t Count = Reg.Ops.size();
    const Sse2Op* Data = Reg.Ops.data();
    for (size_t I = StartIdx; I < Count; ++I) {
        const Sse2Op& Op = Data[I];
        __m128i D = Xmm[Op.DstReg];
        __m128i S{};
        switch (Op.Src) {
        case SrcKind::Xmm:
            S = Xmm[Op.SrcReg];
            break;
        case SrcKind::Mem128:
            S = _mm_loadu_si128(reinterpret_cast<const __m128i*>(BaseHost + Op.Disp));
            break;
        case SrcKind::Mem64:
            S = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(BaseHost + Op.Disp));
            break;
        default:
            break;
        }
        switch (Op.Kind) {
        case OpKind::Cvtdq2pd:  D = _mm_castpd_si128(_mm_cvtepi32_pd(S)); break;
        case OpKind::Packsswb:  D = _mm_packs_epi16(D, S); break;
        case OpKind::Packuswb:  D = _mm_packus_epi16(D, S); break;
        case OpKind::Paddb:     D = _mm_add_epi8(D, S); break;
        case OpKind::Paddsb:    D = _mm_adds_epi8(D, S); break;
        case OpKind::Paddusb:   D = _mm_adds_epu8(D, S); break;
        case OpKind::Pand:      D = _mm_and_si128(D, S); break;
        case OpKind::Pandn:     D = _mm_andnot_si128(D, S); break;
        case OpKind::Pavgb:     D = _mm_avg_epu8(D, S); break;
        case OpKind::Pcmpeqb:   D = _mm_cmpeq_epi8(D, S); break;
        case OpKind::Pcmpgtb:   D = _mm_cmpgt_epi8(D, S); break;
        case OpKind::Pmaddwd:   D = _mm_madd_epi16(D, S); break;
        case OpKind::Pmaxsw:    D = _mm_max_epi16(D, S); break;
        case OpKind::Pmaxub:    D = _mm_max_epu8(D, S); break;
        case OpKind::Pminsw:    D = _mm_min_epi16(D, S); break;
        case OpKind::Pminub:    D = _mm_min_epu8(D, S); break;
        case OpKind::Pmulhuw:   D = _mm_mulhi_epu16(D, S); break;
        case OpKind::Pmulhw:    D = _mm_mulhi_epi16(D, S); break;
        case OpKind::Pmullw:    D = _mm_mullo_epi16(D, S); break;
        case OpKind::Pmuludq:   D = _mm_mul_epu32(D, S); break;
        case OpKind::Por:       D = _mm_or_si128(D, S); break;
        case OpKind::Psadbw:    D = _mm_sad_epu8(D, S); break;
        case OpKind::Psubb:     D = _mm_sub_epi8(D, S); break;
        case OpKind::Psubsb:    D = _mm_subs_epi8(D, S); break;
        case OpKind::Psubusb:   D = _mm_subs_epu8(D, S); break;
        case OpKind::Punpckhbw: D = _mm_unpackhi_epi8(D, S); break;
        case OpKind::Punpcklbw: D = _mm_unpacklo_epi8(D, S); break;
        case OpKind::Pxor:      D = _mm_xor_si128(D, S); break;
        case OpKind::Pshufd:    D = ExecPshufd(S, Op.Imm); break;
        case OpKind::Pshufhw:   D = ExecPshufhw(S, Op.Imm); break;
        case OpKind::Pshuflw:   D = ExecPshuflw(S, Op.Imm); break;
        case OpKind::Shufps:    D = ExecShufps(D, S, Op.Imm); break;
        case OpKind::Pslldq:    D = ExecSlli128(D, Op.Imm); break;
        case OpKind::Psrldq:    D = ExecSrli128(D, Op.Imm); break;
        case OpKind::PsllwImm:  D = _mm_sll_epi16(D, _mm_cvtsi32_si128(Op.Imm)); break;
        case OpKind::PsrawImm:  D = _mm_sra_epi16(D, _mm_cvtsi32_si128(Op.Imm)); break;
        case OpKind::PsrlwImm:  D = _mm_srl_epi16(D, _mm_cvtsi32_si128(Op.Imm)); break;
        case OpKind::PsllwSrc:  D = _mm_sll_epi16(D, S); break;
        case OpKind::PsrawSrc:  D = _mm_sra_epi16(D, S); break;
        case OpKind::PsrlwSrc:  D = _mm_srl_epi16(D, S); break;
        }
        Xmm[Op.DstReg] = D;
    }

    uc_reg_write_batch(Uc, kXmmRegIds, XmmPtrs, XmmCount);
    OutNextRip = Reg.EndVa;
    OutInsns = static_cast<uint32_t>(Count - StartIdx);
    return true;
}

size_t FindRegionContaining(uint64_t Va) {
    for (size_t I = 0; I < gState.Regions.size(); ++I) {
        const auto& R = gState.Regions[I];
        if (Va >= R.StartVa && Va < R.EndVa) return I;
    }
    return gState.Regions.size();
}

void RecordNeg(uint64_t Va) {
    if (gState.NegativeCache.size() >= kMaxNegCacheEntries) {
        gState.NegativeCache.clear();
    }
    gState.NegativeCache.insert(Va);
}

bool CompileOrExtendAt(uint64_t Addr, size_t& OutRegIdx, uint32_t& OutStartIdx) {
    uint64_t AllocBase = 0;
    void* AllocHost = nullptr;
    uint64_t AllocSize = 0;
    if (!UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize) || !AllocHost) {
        RecordNeg(Addr);
        return false;
    }
    const uint64_t AllocEnd = AllocBase + AllocSize;
    if (Addr >= AllocEnd) {
        RecordNeg(Addr);
        return false;
    }

    Sse2Region Built;
    Built.StartVa = Addr;
    size_t MergeIdx = gState.Regions.size();
    uint64_t CurVa = Addr;
    size_t TotalInsns = 0;
    const uint8_t* BaseHost = static_cast<const uint8_t*>(AllocHost);

    while (CurVa < AllocEnd && TotalInsns < kMaxScanInsns) {
        size_t HitIdx = FindRegionContaining(CurVa);
        if (HitIdx < gState.Regions.size() && CurVa == gState.Regions[HitIdx].StartVa) {
            const auto& Existing = gState.Regions[HitIdx];
            bool CompatBase = (Built.BaseZydisReg == ZYDIS_REGISTER_NONE) ||
                              (Existing.BaseZydisReg == ZYDIS_REGISTER_NONE) ||
                              (Built.BaseZydisReg == Existing.BaseZydisReg);
            if (CompatBase) {
                MergeIdx = HitIdx;
                break;
            }
            break;
        }
        size_t Avail = static_cast<size_t>(std::min<uint64_t>(15, AllocEnd - CurVa));
        ZydisDecodedInstruction Insn;
        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
                &UnicornEmu::Decoder,
                BaseHost + (CurVa - AllocBase),
                Avail,
                &Insn,
                Ops)) || Insn.length == 0) {
            break;
        }
        Sse2Op DecOp{};
        bool IsNop = false;
        if (!TryDecodeOne(
                Insn, Ops,
                Built.BaseZydisReg, Built.BaseUcReg,
                Built.MinDisp, Built.MaxDisp, Built.MaxXmmUsed,
                DecOp, IsNop)) {
            break;
        }
        Built.EntryOffsetToIdx[static_cast<uint32_t>(CurVa - Addr)] = static_cast<uint32_t>(Built.Ops.size());
        if (!IsNop) {
            Built.Ops.push_back(DecOp);
        }
        CurVa += Insn.length;
        TotalInsns++;
    }

    if (MergeIdx < gState.Regions.size() && !Built.EntryOffsetToIdx.empty()) {
        Sse2Region& Existing = gState.Regions[MergeIdx];
        const uint32_t Shift = static_cast<uint32_t>(Built.Ops.size());
        const uint32_t PrefixBytes = static_cast<uint32_t>(Existing.StartVa - Addr);
        std::unordered_map<uint32_t, uint32_t> CombinedMap;
        CombinedMap.reserve(Built.EntryOffsetToIdx.size() + Existing.EntryOffsetToIdx.size());
        for (const auto& Kv : Built.EntryOffsetToIdx) {
            CombinedMap.emplace(Kv.first, Kv.second);
        }
        for (const auto& Kv : Existing.EntryOffsetToIdx) {
            CombinedMap.emplace(Kv.first + PrefixBytes, Kv.second + Shift);
        }
        Existing.StartVa = Addr;
        Existing.EntryOffsetToIdx.swap(CombinedMap);
        if (Shift > 0) {
            std::vector<Sse2Op> CombinedOps;
            CombinedOps.reserve(Built.Ops.size() + Existing.Ops.size());
            CombinedOps.insert(CombinedOps.end(), Built.Ops.begin(), Built.Ops.end());
            CombinedOps.insert(CombinedOps.end(), Existing.Ops.begin(), Existing.Ops.end());
            Existing.Ops.swap(CombinedOps);
        }
        if (Existing.BaseZydisReg == ZYDIS_REGISTER_NONE && Built.BaseZydisReg != ZYDIS_REGISTER_NONE) {
            Existing.BaseZydisReg = Built.BaseZydisReg;
            Existing.BaseUcReg = Built.BaseUcReg;
        }
        if (Built.MinDisp < Existing.MinDisp) Existing.MinDisp = Built.MinDisp;
        if (Built.MaxDisp > Existing.MaxDisp) Existing.MaxDisp = Built.MaxDisp;
        if (Built.MaxXmmUsed > Existing.MaxXmmUsed) Existing.MaxXmmUsed = Built.MaxXmmUsed;
        OutRegIdx = MergeIdx;
        OutStartIdx = 0;
        return !Existing.Ops.empty();
    }

    if (TotalInsns < kMinRunInsns || Built.Ops.empty()) {
        RecordNeg(Addr);
        return false;
    }
    Built.EndVa = CurVa;
    if (gState.Regions.size() >= kMaxRegions) {
        gState.Regions.erase(gState.Regions.begin());
    }
    OutRegIdx = gState.Regions.size();
    OutStartIdx = 0;
    gState.Regions.push_back(std::move(Built));
    return true;
}

} // namespace

void ResetCache() {
    gState.LastUc = nullptr;
    gState.Regions.clear();
    gState.NegativeCache.clear();
}

bool TryExecPureSse2Run(
    uc_engine* Uc,
    uint64_t Addr,
    uint64_t& OutNextRip,
    uint32_t& OutInsns)
{
    if (!Uc || Addr < DRIVER_BASE_UC || Addr >= DRIVER_BASE_UC + 0x10000000ULL) {
        return false;
    }
    if (gState.LastUc != Uc) {
        gState.LastUc = Uc;
        gState.Regions.clear();
        gState.NegativeCache.clear();
    }
    if (gState.NegativeCache.contains(Addr)) {
        return false;
    }

    size_t RegIdx = FindRegionContaining(Addr);
    uint32_t StartIdx = 0;
    if (RegIdx < gState.Regions.size()) {
        const auto& Reg = gState.Regions[RegIdx];
        uint32_t Off = static_cast<uint32_t>(Addr - Reg.StartVa);
        auto It = Reg.EntryOffsetToIdx.find(Off);
        if (It == Reg.EntryOffsetToIdx.end()) {
            return false;
        }
        StartIdx = It->second;
    } else if (!CompileOrExtendAt(Addr, RegIdx, StartIdx)) {
        return false;
    }

    const Sse2Region& Reg = gState.Regions[RegIdx];
    if (StartIdx >= Reg.Ops.size()) {
        return false;
    }
    return ExecuteRegion(Uc, Reg, StartIdx, OutNextRip, OutInsns);
}

} // namespace Sse2Fastpath
