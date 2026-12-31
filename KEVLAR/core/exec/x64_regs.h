#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>

namespace UnicornRegs {

inline constexpr int kGprRegIds[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

struct GprSnapshot {
    uint64_t Val[16] = {};
};

inline bool ReadGprs(uc_engine* Uc, GprSnapshot& Out) {
    void* Ptrs[16];
    for (int I = 0; I < 16; ++I) Ptrs[I] = &Out.Val[I];
    return uc_reg_read_batch(Uc, const_cast<int*>(kGprRegIds), Ptrs, 16) == UC_ERR_OK;
}

inline bool WriteGprs(uc_engine* Uc, const GprSnapshot& In) {
    void* Ptrs[16];
    for (int I = 0; I < 16; ++I) Ptrs[I] = const_cast<uint64_t*>(&In.Val[I]);
    return uc_reg_write_batch(Uc, const_cast<int*>(kGprRegIds), Ptrs, 16) == UC_ERR_OK;
}

inline bool ReadApiArgs(
    uc_engine* Uc,
    uint64_t& OutRcx,
    uint64_t& OutRdx,
    uint64_t& OutR8,
    uint64_t& OutR9,
    uint64_t& OutRsp,
    uint64_t* OutRax = nullptr)
{
    int Ids[6] = {
        UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
        UC_X86_REG_R9,  UC_X86_REG_RSP, UC_X86_REG_RAX
    };
    void* Vals[6] = { &OutRcx, &OutRdx, &OutR8, &OutR9, &OutRsp, OutRax };
    return uc_reg_read_batch(Uc, Ids, Vals, OutRax ? 6 : 5) == UC_ERR_OK;
}

} // namespace UnicornRegs
