#include "core/exec/insn_emulator_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

#include <windows.h>
#include <intrin.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>

namespace {

struct alignas(32) HostStepFrame {
    uint8_t Ymm[16][32]; // 0x000
    uint64_t Gpr[16];    // 0x200 (RAX=0, RCX=1, RDX=2, RBX=3, RSP=4, RBP=5, RSI=6, RDI=7, R8..R15=8..15)
    uint64_t Rflags;     // 0x280
    uint32_t Mxcsr;      // 0x288
    uint32_t Pad;        // 0x28C
};

static_assert(offsetof(HostStepFrame, Gpr) == 0x200);
static_assert(offsetof(HostStepFrame, Rflags) == 0x280);
static_assert(offsetof(HostStepFrame, Mxcsr) == 0x288);

using TrampolineFn = void (*)(HostStepFrame* Frame, const void* InsnSlot);

constexpr size_t kPageSize = 0x1000;
constexpr size_t kSlotSize = 0x10;
constexpr size_t kMaxSlots = kPageSize / kSlotSize;

bool HostSupportsAvx() {
    static const bool Supported = []() {
        int Info[4]{};
        __cpuid(Info, 1);
        const bool HasOsXSave = (Info[2] & (1 << 27)) != 0;
        const bool HasAvx = (Info[2] & (1 << 28)) != 0;
        if (!HasOsXSave || !HasAvx) {
            return false;
        }
        const unsigned __int64 Xcr0 = _xgetbv(0);
        return (Xcr0 & 0x6ULL) == 0x6ULL;
    }();
    return Supported;
}

void EmitBytes(std::vector<uint8_t>& Out, std::initializer_list<uint8_t> Bytes) {
    Out.insert(Out.end(), Bytes);
}

void EmitU32(std::vector<uint8_t>& Out, uint32_t Val) {
    const uint8_t* P = reinterpret_cast<const uint8_t*>(&Val);
    Out.insert(Out.end(), P, P + 4);
}

std::vector<uint8_t> BuildTrampolineCode() {
    std::vector<uint8_t> C;
    C.reserve(512);

    // Save non-volatile GPRs (8 pushes = 64 bytes).
    EmitBytes(C, { 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57 });
    // sub rsp, 0xC8 (stack is now 16-byte aligned).
    EmitBytes(C, { 0x48, 0x81, 0xEC });
    EmitU32(C, 0xC8);

    // Save caller XMM6..XMM15 at [rsp + 0x20 + (i-6)*0x10].
    for (int I = 6; I < 16; ++I) {
        if (I >= 8) C.push_back(0x44);
        EmitBytes(C, { 0x0F, 0x29, static_cast<uint8_t>(0x84 | ((I & 7) << 3)), 0x24 });
        EmitU32(C, static_cast<uint32_t>(0x20 + (I - 6) * 0x10));
    }

    // [rsp+0x00]=rcx (frame), [rsp+0x08]=rdx (insn slot), [rsp+0x10]=saved host MXCSR.
    EmitBytes(C, { 0x48, 0x89, 0x0C, 0x24 });       // mov [rsp], rcx
    EmitBytes(C, { 0x48, 0x89, 0x54, 0x24, 0x08 }); // mov [rsp+8], rdx
    EmitBytes(C, { 0x0F, 0xAE, 0x5C, 0x24, 0x10 }); // stmxcsr [rsp+0x10]
    EmitBytes(C, { 0x0F, 0xAE, 0x91 });             // ldmxcsr [rcx+0x288]
    EmitU32(C, 0x288);

    // Load YMM0..YMM15 from [rcx + i*0x20].
    for (int I = 0; I < 16; ++I) {
        EmitBytes(C, { 0xC5, static_cast<uint8_t>(I < 8 ? 0xFC : 0x7C), 0x10,
                       static_cast<uint8_t>(0x81 | ((I & 7) << 3)) });
        EmitU32(C, static_cast<uint32_t>(I * 0x20));
    }

    // Load guest RFLAGS.
    EmitBytes(C, { 0xFF, 0xB1 }); // push qword ptr [rcx+0x280]
    EmitU32(C, 0x280);
    C.push_back(0x9D);            // popfq

    // Load guest GPRs (skip RSP=4, load RCX=1 last).
    for (int Reg = 0; Reg < 16; ++Reg) {
        if (Reg == 4 || Reg == 1) continue;
        EmitBytes(C, { static_cast<uint8_t>(Reg < 8 ? 0x48 : 0x4C), 0x8B,
                       static_cast<uint8_t>(0x81 | ((Reg & 7) << 3)) });
        EmitU32(C, static_cast<uint32_t>(0x200 + Reg * 8));
    }
    EmitBytes(C, { 0x48, 0x8B, 0x89 }); // mov rcx, [rcx+0x208]
    EmitU32(C, 0x208);

    // call qword ptr [rsp+8]
    EmitBytes(C, { 0xFF, 0x54, 0x24, 0x08 });

    // Save guest RAX, reload Frame* into RAX.
    EmitBytes(C, { 0x48, 0x89, 0x44, 0x24, 0x18 }); // mov [rsp+0x18], rax
    EmitBytes(C, { 0x48, 0x8B, 0x04, 0x24 });       // mov rax, [rsp]

    // Save guest GPRs (skip RSP=4 and RAX=0).
    for (int Reg = 1; Reg < 16; ++Reg) {
        if (Reg == 4) continue;
        EmitBytes(C, { static_cast<uint8_t>(Reg < 8 ? 0x48 : 0x4C), 0x89,
                       static_cast<uint8_t>(0x80 | ((Reg & 7) << 3)) });
        EmitU32(C, static_cast<uint32_t>(0x200 + Reg * 8));
    }
    EmitBytes(C, { 0x48, 0x8B, 0x4C, 0x24, 0x18 }); // mov rcx, [rsp+0x18]
    EmitBytes(C, { 0x48, 0x89, 0x88 });             // mov [rax+0x200], rcx
    EmitU32(C, 0x200);

    // Save guest RFLAGS.
    C.push_back(0x9C);            // pushfq
    EmitBytes(C, { 0x8F, 0x80 }); // pop qword ptr [rax+0x280]
    EmitU32(C, 0x280);

    // Store YMM0..YMM15 back to [rax + i*0x20].
    for (int I = 0; I < 16; ++I) {
        EmitBytes(C, { 0xC5, static_cast<uint8_t>(I < 8 ? 0xFC : 0x7C), 0x11,
                       static_cast<uint8_t>(0x80 | ((I & 7) << 3)) });
        EmitU32(C, static_cast<uint32_t>(I * 0x20));
    }

    // Restore host MXCSR and upper YMM state.
    EmitBytes(C, { 0x0F, 0xAE, 0x54, 0x24, 0x10 }); // ldmxcsr [rsp+0x10]
    EmitBytes(C, { 0xC5, 0xF8, 0x77 });             // vzeroupper

    // Restore caller XMM6..XMM15.
    for (int I = 6; I < 16; ++I) {
        if (I >= 8) C.push_back(0x44);
        EmitBytes(C, { 0x0F, 0x28, static_cast<uint8_t>(0x84 | ((I & 7) << 3)), 0x24 });
        EmitU32(C, static_cast<uint32_t>(0x20 + (I - 6) * 0x10));
    }

    // add rsp, 0xC8; pop non-volatiles; ret.
    EmitBytes(C, { 0x48, 0x81, 0xC4 });
    EmitU32(C, 0xC8);
    EmitBytes(C, { 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3 });
    return C;
}

class HostStepSlab {
public:
    HostStepSlab() = default;
    ~HostStepSlab() {
        if (Base_) VirtualFree(Base_, 0, MEM_RELEASE);
    }
    HostStepSlab(const HostStepSlab&) = delete;
    HostStepSlab& operator=(const HostStepSlab&) = delete;

    bool EnsureInit() {
        if (Ready_) return true;
        if (Failed_) return false;
        // 3 contiguous pages: [0]=trampoline RX, [1]=instruction slots RX, [2]=data scratch RW.
        Base_ = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, kPageSize * 3, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!Base_) {
            Failed_ = true;
            return false;
        }
        auto Code = BuildTrampolineCode();
        if (Code.size() > kPageSize) {
            Failed_ = true;
            return false;
        }
        std::memcpy(Base_, Code.data(), Code.size());
        DWORD OldProt = 0;
        if (!VirtualProtect(Base_, kPageSize * 2, PAGE_EXECUTE_READ, &OldProt)) {
            Failed_ = true;
            return false;
        }
        FlushInstructionCache(GetCurrentProcess(), Base_, kPageSize);
        Trampoline_ = reinterpret_cast<TrampolineFn>(Base_);
        Slots_ = Base_ + kPageSize;
        Scratch_ = Base_ + kPageSize * 2;
        Ready_ = true;
        return true;
    }

    uint8_t* Scratch() const { return Scratch_; }
    uint8_t* SlotsBase() const { return Slots_; }
    TrampolineFn Trampoline() const { return Trampoline_; }

    const uint8_t* GetOrPlaceSlot(const std::array<uint8_t, kSlotSize>& Key) {
        auto It = Cache_.find(Key);
        if (It != Cache_.end()) {
            return Slots_ + It->second * kSlotSize;
        }
        if (NextSlot_ >= kMaxSlots) {
            return nullptr;
        }
        const size_t Idx = NextSlot_++;
        uint8_t* Dst = Slots_ + Idx * kSlotSize;
        DWORD OldProt = 0;
        if (!VirtualProtect(Slots_, kPageSize, PAGE_READWRITE, &OldProt)) {
            return nullptr;
        }
        std::memcpy(Dst, Key.data(), kSlotSize);
        DWORD Unused = 0;
        VirtualProtect(Slots_, kPageSize, PAGE_EXECUTE_READ, &Unused);
        FlushInstructionCache(GetCurrentProcess(), Dst, kSlotSize);
        Cache_[Key] = Idx;
        return Dst;
    }

    const uint8_t* GetOrPlaceRipRelSlot(
        const std::array<uint8_t, kSlotSize>& KeyWithZeroDisp,
        uint8_t InsnLen,
        uint8_t DispOff)
    {
        auto It = RipRelCache_.find(KeyWithZeroDisp);
        if (It != RipRelCache_.end()) {
            return Slots_ + It->second * kSlotSize;
        }
        if (NextSlot_ >= kMaxSlots) {
            return nullptr;
        }
        const size_t Idx = NextSlot_++;
        uint8_t* Dst = Slots_ + Idx * kSlotSize;
        std::array<uint8_t, kSlotSize> Patched = KeyWithZeroDisp;
        const int64_t Target = reinterpret_cast<int64_t>(Scratch_);
        const int64_t NextIp = reinterpret_cast<int64_t>(Dst + InsnLen);
        const int32_t NewDisp = static_cast<int32_t>(Target - NextIp);
        std::memcpy(Patched.data() + DispOff, &NewDisp, 4);
        DWORD OldProt = 0;
        if (!VirtualProtect(Slots_, kPageSize, PAGE_READWRITE, &OldProt)) {
            return nullptr;
        }
        std::memcpy(Dst, Patched.data(), kSlotSize);
        DWORD Unused = 0;
        VirtualProtect(Slots_, kPageSize, PAGE_EXECUTE_READ, &Unused);
        FlushInstructionCache(GetCurrentProcess(), Dst, kSlotSize);
        RipRelCache_[KeyWithZeroDisp] = Idx;
        return Dst;
    }

private:
    uint8_t* Base_ = nullptr;
    uint8_t* Slots_ = nullptr;
    uint8_t* Scratch_ = nullptr;
    TrampolineFn Trampoline_ = nullptr;
    std::map<std::array<uint8_t, kSlotSize>, size_t> Cache_;
    std::map<std::array<uint8_t, kSlotSize>, size_t> RipRelCache_;
    size_t NextSlot_ = 1; // Slot 0 reserved for fallback dynamically patched RIP-relative instructions.
    bool Ready_ = false;
    bool Failed_ = false;
};

int GprIndexFromZydis(ZydisRegister Reg) {
    switch (Reg) {
    case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_RAX: return 0;
    case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_RCX: return 1;
    case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_RDX: return 2;
    case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_RBX: return 3;
    case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_RSP: return 4;
    case ZYDIS_REGISTER_BPL: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_RBP: return 5;
    case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_RSI: return 6;
    case ZYDIS_REGISTER_DIL: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_RDI: return 7;
    case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R8: return 8;
    case ZYDIS_REGISTER_R9B: case ZYDIS_REGISTER_R9W: case ZYDIS_REGISTER_R9D: case ZYDIS_REGISTER_R9: return 9;
    case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10: return 10;
    case ZYDIS_REGISTER_R11B: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11: return 11;
    case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12: return 12;
    case ZYDIS_REGISTER_R13B: case ZYDIS_REGISTER_R13W: case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13: return 13;
    case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14: return 14;
    case ZYDIS_REGISTER_R15B: case ZYDIS_REGISTER_R15W: case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15: return 15;
    default: return -1;
    }
}

bool IsAllowedIsaSet(ZydisISASet Isa) {
    switch (Isa) {
    case ZYDIS_ISA_SET_SSE:
    case ZYDIS_ISA_SET_SSE2:
    case ZYDIS_ISA_SET_SSE3:
    case ZYDIS_ISA_SET_SSSE3:
    case ZYDIS_ISA_SET_SSE4:
    case ZYDIS_ISA_SET_SSE4A:
    case ZYDIS_ISA_SET_AVX:
    case ZYDIS_ISA_SET_AVX2:
    case ZYDIS_ISA_SET_FMA:
    case ZYDIS_ISA_SET_F16C:
    case ZYDIS_ISA_SET_AES:
    case ZYDIS_ISA_SET_VAES:
    case ZYDIS_ISA_SET_PCLMULQDQ:
    case ZYDIS_ISA_SET_VPCLMULQDQ:
    case ZYDIS_ISA_SET_BMI1:
    case ZYDIS_ISA_SET_BMI2:
    case ZYDIS_ISA_SET_ADOX_ADCX:
    case ZYDIS_ISA_SET_POPCNT:
    case ZYDIS_ISA_SET_LZCNT:
    case ZYDIS_ISA_SET_MOVBE:
    case ZYDIS_ISA_SET_SHA:
    case ZYDIS_ISA_SET_GFNI:
        return true;
    default:
        return false;
    }
}

bool IsSafeForHostSimdStep(
    const ZydisDecodedInstruction& Instr,
    const ZydisDecodedOperand* Operands,
    int& OutMemIdx)
{
    OutMemIdx = -1;
    if (Instr.length == 0 || Instr.length > kSlotSize - 1) return false;
    if (Instr.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE) return false;
    if ((Instr.attributes & (ZYDIS_ATTRIB_IS_PRIVILEGED | ZYDIS_ATTRIB_HAS_LOCK |
                             ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE |
                             ZYDIS_ATTRIB_HAS_REPNE | ZYDIS_ATTRIB_HAS_SEGMENT_FS |
                             ZYDIS_ATTRIB_HAS_SEGMENT_GS)) != 0) {
        return false;
    }
    if (!IsAllowedIsaSet(Instr.meta.isa_set)) return false;

    int MemCount = 0;
    uint32_t NonMemGprMask = 0;
    for (int I = 0; I < Instr.operand_count; ++I) {
        const auto& Op = Operands[I];
        if (Op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const auto R = Op.reg.value;
            if (R == ZYDIS_REGISTER_RSP || R == ZYDIS_REGISTER_ESP ||
                R == ZYDIS_REGISTER_RIP || R == ZYDIS_REGISTER_EIP) {
                return false;
            }
            const int GIdx = GprIndexFromZydis(R);
            if (GIdx >= 0) NonMemGprMask |= (1u << GIdx);
        } else if (Op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (Op.mem.type == ZYDIS_MEMOP_TYPE_MEM) {
                if (Op.mem.segment == ZYDIS_REGISTER_FS || Op.mem.segment == ZYDIS_REGISTER_GS)
                    return false;
                if (Op.size == 0 || (Op.size / 8) > 32) return false;
                OutMemIdx = I;
                MemCount++;
            }
        }
    }
    if (MemCount > 1) return false;
    if (OutMemIdx >= 0) {
        const auto& M = Operands[OutMemIdx].mem;
        if (M.base == ZYDIS_REGISTER_RIP) {
            if (M.index != ZYDIS_REGISTER_NONE || Instr.raw.disp.size != 32) return false;
        } else if (M.base != ZYDIS_REGISTER_NONE) {
            const int BIdx = GprIndexFromZydis(M.base);
            if (BIdx < 0 || BIdx == 4 || (NonMemGprMask & (1u << BIdx)) != 0) return false;
            if (M.index != ZYDIS_REGISTER_NONE) {
                const int XIdx = GprIndexFromZydis(M.index);
                if (XIdx < 0 || XIdx == 4 || (NonMemGprMask & (1u << XIdx)) != 0) return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

bool ExecuteSafely(TrampolineFn Fn, HostStepFrame* Frame, const void* Slot) {
    __try {
        Fn(Frame, Slot);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::mutex gSlabMu;
HostStepSlab gSlab;

constexpr int kUcGprIds[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

} // namespace

bool TryHostStepSimd(
    uc_engine* Uc,
    const ZydisDecodedInstruction& Instr,
    ZydisDecodedOperand* Operands,
    uint64_t Rip,
    const uint8_t* CodeBytes)
{
    if (!KevlarGlobal::HostStepSimdEnabled || !Uc || !CodeBytes || !HostSupportsAvx()) {
        return false;
    }
    int MemIdx = -1;
    if (!IsSafeForHostSimdStep(Instr, Operands, MemIdx)) {
        return false;
    }

    std::lock_guard<std::mutex> Lock(gSlabMu);
    if (!gSlab.EnsureInit()) {
        return false;
    }

    alignas(32) HostStepFrame Frame{};
    static int kReadRegIds[34] = {
        UC_X86_REG_YMM0,  UC_X86_REG_YMM1,  UC_X86_REG_YMM2,  UC_X86_REG_YMM3,
        UC_X86_REG_YMM4,  UC_X86_REG_YMM5,  UC_X86_REG_YMM6,  UC_X86_REG_YMM7,
        UC_X86_REG_YMM8,  UC_X86_REG_YMM9,  UC_X86_REG_YMM10, UC_X86_REG_YMM11,
        UC_X86_REG_YMM12, UC_X86_REG_YMM13, UC_X86_REG_YMM14, UC_X86_REG_YMM15,
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RFLAGS, UC_X86_REG_MXCSR
    };
    uint32_t Mxcsr = 0x1F80;
    void* ReadVals[34];
    for (int I = 0; I < 16; ++I) {
        ReadVals[I] = Frame.Ymm[I];
        ReadVals[16 + I] = &Frame.Gpr[I];
    }
    ReadVals[32] = &Frame.Rflags;
    ReadVals[33] = &Mxcsr;
    if (uc_reg_read_batch(Uc, kReadRegIds, ReadVals, 34) != UC_ERR_OK) {
        for (int I = 0; I < 16; ++I) {
            uc_reg_read(Uc, UC_X86_REG_YMM0 + I, Frame.Ymm[I]);
            uc_reg_read(Uc, kUcGprIds[I], &Frame.Gpr[I]);
        }
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Frame.Rflags);
        if (uc_reg_read(Uc, UC_X86_REG_MXCSR, &Mxcsr) != UC_ERR_OK) {
            Mxcsr = 0x1F80;
        }
    }
    // Preserve rounding/FTZ/DAZ bits, clear sticky flags, and keep SIMD FP exceptions masked
    // (Unicorn initializes MXCSR to 0x0, which would unmask host #XM exceptions).
    Frame.Mxcsr = (Mxcsr & 0xFFC0u) | 0x1F80u;

    uint64_t GuestMemAddr = 0;
    size_t MemSize = 0;
    bool MemRead = false;
    bool MemWrite = false;
    int SavedBaseIdx = -1;
    int SavedIndexIdx = -1;
    uint64_t SavedBaseVal = 0;
    uint64_t SavedIndexVal = 0;
    bool IsRipRel = false;

    std::array<uint8_t, kSlotSize> SlotBytes{};
    SlotBytes.fill(0xCC);
    std::memcpy(SlotBytes.data(), CodeBytes, Instr.length);
    SlotBytes[Instr.length] = 0xC3; // ret

    if (MemIdx >= 0) {
        const auto& Mop = Operands[MemIdx];
        GuestMemAddr = ComputeAddr(Uc, Mop, Instr, Rip);
        MemSize = Mop.size / 8;
        MemRead = (Mop.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
        MemWrite = (Mop.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
        std::memset(gSlab.Scratch(), 0, 32);
        if (MemRead && !InsnMemRead(Uc, GuestMemAddr, gSlab.Scratch(), MemSize)) {
            return false;
        }
        if (Mop.mem.base == ZYDIS_REGISTER_RIP) {
            IsRipRel = true;
            // Temporarily patch disp32 against slot address (filled below after lookup).
        } else {
            const int64_t Disp = Mop.mem.disp.has_displacement ? Mop.mem.disp.value : 0;
            SavedBaseIdx = GprIndexFromZydis(Mop.mem.base);
            SavedBaseVal = Frame.Gpr[SavedBaseIdx];
            Frame.Gpr[SavedBaseIdx] = reinterpret_cast<uint64_t>(gSlab.Scratch()) - static_cast<uint64_t>(Disp);
            if (Mop.mem.index != ZYDIS_REGISTER_NONE) {
                SavedIndexIdx = GprIndexFromZydis(Mop.mem.index);
                SavedIndexVal = Frame.Gpr[SavedIndexIdx];
                Frame.Gpr[SavedIndexIdx] = 0;
            }
        }
    }

    const uint8_t* Slot = nullptr;
    if (IsRipRel) {
        if (Instr.raw.disp.offset + 4 > Instr.length) {
            return false;
        }
        std::array<uint8_t, kSlotSize> ZeroDispKey = SlotBytes;
        std::memset(ZeroDispKey.data() + Instr.raw.disp.offset, 0, 4);
        Slot = gSlab.GetOrPlaceRipRelSlot(ZeroDispKey, Instr.length, Instr.raw.disp.offset);
        if (!Slot) {
            // Fallback to slot 0 if cache page is full.
            uint8_t* DynSlot = gSlab.SlotsBase();
            const int64_t Target = reinterpret_cast<int64_t>(gSlab.Scratch());
            const int64_t NextIp = reinterpret_cast<int64_t>(DynSlot + Instr.length);
            const int32_t NewDisp = static_cast<int32_t>(Target - NextIp);
            std::memcpy(SlotBytes.data() + Instr.raw.disp.offset, &NewDisp, 4);
            DWORD OldProt = 0;
            if (!VirtualProtect(DynSlot, kPageSize, PAGE_READWRITE, &OldProt)) {
                return false;
            }
            std::memcpy(DynSlot, SlotBytes.data(), kSlotSize);
            DWORD Unused = 0;
            VirtualProtect(DynSlot, kPageSize, PAGE_EXECUTE_READ, &Unused);
            FlushInstructionCache(GetCurrentProcess(), DynSlot, kSlotSize);
            Slot = DynSlot;
        }
    } else {
        Slot = gSlab.GetOrPlaceSlot(SlotBytes);
    }
    if (!Slot) {
        return false;
    }

    if (!ExecuteSafely(gSlab.Trampoline(), &Frame, Slot)) {
        return false;
    }

    if (SavedBaseIdx >= 0) Frame.Gpr[SavedBaseIdx] = SavedBaseVal;
    if (SavedIndexIdx >= 0) Frame.Gpr[SavedIndexIdx] = SavedIndexVal;

    if (MemWrite && !InsnMemWrite(Uc, GuestMemAddr, gSlab.Scratch(), MemSize)) {
        return false;
    }

    static int kWriteRegIds[32] = {
        UC_X86_REG_YMM0,  UC_X86_REG_YMM1,  UC_X86_REG_YMM2,  UC_X86_REG_YMM3,
        UC_X86_REG_YMM4,  UC_X86_REG_YMM5,  UC_X86_REG_YMM6,  UC_X86_REG_YMM7,
        UC_X86_REG_YMM8,  UC_X86_REG_YMM9,  UC_X86_REG_YMM10, UC_X86_REG_YMM11,
        UC_X86_REG_YMM12, UC_X86_REG_YMM13, UC_X86_REG_YMM14, UC_X86_REG_YMM15,
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        /* skip RSP */  UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RFLAGS
    };
    void* WriteVals[32];
    int WIdx = 0;
    for (int I = 0; I < 16; ++I) WriteVals[WIdx++] = Frame.Ymm[I];
    for (int I = 0; I < 16; ++I) {
        if (I != 4) WriteVals[WIdx++] = &Frame.Gpr[I];
    }
    WriteVals[WIdx++] = &Frame.Rflags;
    uc_reg_write_batch(Uc, kWriteRegIds, WriteVals, WIdx);
    KevlarTelemetry::RecordHostStepSimd();
    return true;
}
