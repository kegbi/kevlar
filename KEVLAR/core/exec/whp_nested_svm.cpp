#include "core/exec/whp_nested_svm.h"

#include <Logger/Logger.h>
#include <Zydis/Zydis.h>
#include <unicorn/x86.h>

#include <cstring>

namespace KevlarBackend {
namespace {

inline void WriteU64(uint8_t* Base, uint64_t Off, uint64_t Val) noexcept {
    std::memcpy(Base + Off, &Val, sizeof(Val));
}

inline void WriteU32(uint8_t* Base, uint64_t Off, uint32_t Val) noexcept {
    std::memcpy(Base + Off, &Val, sizeof(Val));
}

WHV_REGISTER_VALUE MakeWhpSeg(uint64_t Base, uint32_t Limit, uint16_t Selector, uint16_t Attributes) noexcept {
    WHV_REGISTER_VALUE V{};
    V.Segment.Base = Base;
    V.Segment.Limit = Limit;
    V.Segment.Selector = Selector;
    V.Segment.Attributes = Attributes;
    return V;
}

void EmitL1Trampoline(uint8_t* CodePage, uint32_t VmcbGpa, uint32_t HsaveGpa) noexcept {
    uint8_t Code[42] = {
        // Cold init (0..27): enable EFER.SVME (MSR 0xC0000080 |= 0x1000)
        0xB9, 0x80, 0x00, 0x00, 0xC0,       // 0:  mov ecx, 0xC0000080
        0x0F, 0x32,                         // 5:  rdmsr
        0x0D, 0x00, 0x10, 0x00, 0x00,       // 7:  or eax, 0x1000
        0x0F, 0x30,                         // 12: wrmsr
        // Set VM_HSAVE_PA (MSR 0xC0010117 = HsaveGpa)
        0xB9, 0x17, 0x01, 0x01, 0xC0,       // 14: mov ecx, 0xC0010117
        0xB8, 0x00, 0x00, 0x00, 0x00,       // 19: mov eax, <HsaveGpa>
        0x31, 0xD2,                         // 24: xor edx, edx
        0x0F, 0x30,                         // 26: wrmsr
        // kL1TrampInitTrapOff (28..29): notify host that cold init finished
        0xE6, static_cast<uint8_t>(kWhpNestedTrapPort),
        // kL1TrampLoopOff (30..37): enter L2 via VMRUN
        0xB8, 0x00, 0x00, 0x00, 0x00,       // 30: mov eax, <VmcbGpa>
        0x0F, 0x01, 0xD8,                   // 35: vmrun rax
        // kL1TrampVmexitTrapOff (38..39): notify host of L2->L1 VMEXIT
        0xE6, static_cast<uint8_t>(kWhpNestedTrapPort),
        // Loop back to kL1TrampLoopOff (40..41): rel8 = 30 - 42 = -12 (0xF4)
        0xEB, 0xF4,
    };
    std::memcpy(Code + 20, &HsaveGpa, sizeof(HsaveGpa));
    std::memcpy(Code + 31, &VmcbGpa, sizeof(VmcbGpa));
    std::memcpy(CodePage, Code, sizeof(Code));
}

} // namespace

WHV_REGISTER_NAME SvmGprIndexToWhpReg(uint8_t SvmIdx) noexcept {
    static constexpr WHV_REGISTER_NAME kRegs[16] = {
        WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
        WHvX64RegisterRsp, WHvX64RegisterRbp, WHvX64RegisterRsi, WHvX64RegisterRdi,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
    };
    return kRegs[SvmIdx & 15u];
}

int SvmGprIndexToUcReg(uint8_t SvmIdx) noexcept {
    static constexpr int kUcRegs[16] = {
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    };
    return kUcRegs[SvmIdx & 15u];
}

bool IsVmcbOwnedWhpReg(WHV_REGISTER_NAME Name) noexcept {
    switch (Name) {
    case WHvX64RegisterRax:
    case WHvX64RegisterRsp:
    case WHvX64RegisterRip:
    case WHvX64RegisterRflags:
    case WHvX64RegisterCr0:
    case WHvX64RegisterCr2:
    case WHvX64RegisterCr3:
    case WHvX64RegisterCr4:
    case WHvX64RegisterEfer:
    case WHvX64RegisterDr6:
    case WHvX64RegisterDr7:
    case WHvX64RegisterEs:
    case WHvX64RegisterCs:
    case WHvX64RegisterSs:
    case WHvX64RegisterDs:
    case WHvX64RegisterGdtr:
    case WHvX64RegisterIdtr:
        return true;
    default:
        return false;
    }
}

bool DecodeSvmMovCrGpr(const uint8_t* Bytes, size_t Len, bool IsWrite, uint8_t& OutSvmGprIdx, uint64_t& OutInsLen) noexcept {
    if (!Bytes || Len == 0) return false;
    ZydisDecoder Decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        return false;
    }
    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, Bytes, Len, &Instr, Ops)) || Instr.operand_count < 2) {
        return false;
    }
    const ZydisDecodedOperand& GprOp = IsWrite ? Ops[1] : Ops[0];
    if (GprOp.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    uint8_t Idx = 0xFFu;
    switch (GprOp.reg.value) {
    case ZYDIS_REGISTER_RAX: Idx = 0;  break;
    case ZYDIS_REGISTER_RCX: Idx = 1;  break;
    case ZYDIS_REGISTER_RDX: Idx = 2;  break;
    case ZYDIS_REGISTER_RBX: Idx = 3;  break;
    case ZYDIS_REGISTER_RSP: Idx = 4;  break;
    case ZYDIS_REGISTER_RBP: Idx = 5;  break;
    case ZYDIS_REGISTER_RSI: Idx = 6;  break;
    case ZYDIS_REGISTER_RDI: Idx = 7;  break;
    case ZYDIS_REGISTER_R8:  Idx = 8;  break;
    case ZYDIS_REGISTER_R9:  Idx = 9;  break;
    case ZYDIS_REGISTER_R10: Idx = 10; break;
    case ZYDIS_REGISTER_R11: Idx = 11; break;
    case ZYDIS_REGISTER_R12: Idx = 12; break;
    case ZYDIS_REGISTER_R13: Idx = 13; break;
    case ZYDIS_REGISTER_R14: Idx = 14; break;
    case ZYDIS_REGISTER_R15: Idx = 15; break;
    default: return false;
    }
    OutSvmGprIdx = Idx;
    OutInsLen = Instr.length;
    return true;
}

WhpNestedSvmManager::~WhpNestedSvmManager() {
    if (BaseMem_) {
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
    }
}

bool WhpNestedSvmManager::Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part) {
    if (BaseMem_) return true;
    if (!Api.MapGpaRange || !Part) return false;

    BaseMem_ = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kWhpNestedSvmRegionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!BaseMem_) {
        Logger::Log("{RED}[WHP-SVM] VirtualAlloc(%llu bytes) failed: %lu{RESET}\n",
            (unsigned long long)kWhpNestedSvmRegionSize, GetLastError());
        return false;
    }
    std::memset(BaseMem_, 0, kWhpNestedSvmRegionSize);

    // Build L1 identity page tables mapping 0x02000000..0x02200000 via a single 2 MiB PDE.
    constexpr uint64_t kPdIndex = (kWhpNestedSvmBaseGpa >> 21) & 0x1FFULL; // 16
    WriteU64(BaseMem_, 0x0000ULL, (kWhpNestedSvmBaseGpa + 0x1000ULL) | 0x7ULL);
    WriteU64(BaseMem_, 0x1000ULL, (kWhpNestedSvmBaseGpa + 0x2000ULL) | 0x7ULL);
    WriteU64(BaseMem_, 0x2000ULL + kPdIndex * 8ULL, kWhpNestedSvmBaseGpa | 0x87ULL);

    // Fill 8 KiB MSRPM with 0xFF so 100% of MSR reads & writes in all 3 ranges trap to L1.
    // MSRs outside those ranges are intercepted unconditionally by AMD SVM hardware.
    std::memset(BaseMem_ + kWhpNestedMsrpmOffset, 0xFF, kWhpNestedMsrpmSize);

    for (uint32_t Vp = 0; Vp < kWhpNestedMaxVps; ++Vp) {
        const uint64_t VpOff = kWhpNestedVpAreaOffset + static_cast<uint64_t>(Vp) * kWhpNestedVpAreaStride;
        const uint32_t VmcbGpa = static_cast<uint32_t>(kWhpNestedSvmBaseGpa + VpOff + kWhpNestedVpVmcbOffset);
        const uint32_t HsaveGpa = static_cast<uint32_t>(kWhpNestedSvmBaseGpa + VpOff + kWhpNestedVpHsaveOffset);
        EmitL1Trampoline(BaseMem_ + VpOff + kWhpNestedVpCodeOffset, VmcbGpa, HsaveGpa);
        ResetVmcbDefaults(reinterpret_cast<SvmVmcb*>(BaseMem_ + VpOff + kWhpNestedVpVmcbOffset));
    }

    const WHV_MAP_GPA_RANGE_FLAGS Flags =
        WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
    const HRESULT Hr = Api.MapGpaRange(Part, BaseMem_, kWhpNestedSvmBaseGpa, kWhpNestedSvmRegionSize, Flags);
    if (FAILED(Hr)) {
        Logger::Log("{RED}[WHP-SVM] MapGpaRange(nested region @ 0x%llx) failed: hr=0x%08lX{RESET}\n",
            (unsigned long long)kWhpNestedSvmBaseGpa, Hr);
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
        return false;
    }

    VpColdInitMask_.store(0u, std::memory_order_release);
    return true;
}

void WhpNestedSvmManager::Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part) {
    if (BaseMem_) {
        if (Api && Api->UnmapGpaRange && Part) {
            Api->UnmapGpaRange(Part, kWhpNestedSvmBaseGpa, kWhpNestedSvmRegionSize);
        }
        VirtualFree(BaseMem_, 0, MEM_RELEASE);
        BaseMem_ = nullptr;
    }
    VpColdInitMask_.store(0u, std::memory_order_release);
}

void WhpNestedSvmManager::ResetVmcbDefaults(SvmVmcb* Vmcb, uint64_t NCr3Gpa) noexcept {
    if (!Vmcb) return;
    std::memset(Vmcb, 0, sizeof(*Vmcb));
    Vmcb->InterceptCr = kSvmDefaultInterceptCr;
    Vmcb->InterceptDr = kSvmDefaultInterceptDr;
    Vmcb->InterceptExceptions = 0u;
    Vmcb->InterceptMisc1 = kSvmDefaultInterceptMisc1;
    Vmcb->InterceptMisc2 = kSvmDefaultInterceptMisc2;
    Vmcb->MsrpmBasePa = kWhpNestedSvmBaseGpa + kWhpNestedMsrpmOffset;
    Vmcb->GuestAsid = 1u;
    Vmcb->TlbControl = 1u;
    if (NCr3Gpa != 0ULL) {
        Vmcb->NpEnable = 1ULL;
        Vmcb->NCr3 = NCr3Gpa;
    } else {
        Vmcb->NpEnable = 0ULL;
        Vmcb->NCr3 = 0ULL;
    }
    Vmcb->VmcbClean = 0u;
    Vmcb->Cpl = 0u;
    Vmcb->Efer = kSvmBaseEferMask;
    Vmcb->Cr0 = 0x80050033ULL;
    Vmcb->Cr4 = 0x06F8ULL;
    Vmcb->Dr6 = 0xFFFF0FF0ULL;
    Vmcb->Dr7 = 0x400ULL;
    Vmcb->Rflags = 0x2ULL;
    Vmcb->GPat = 0x0007040600070406ULL;
}

NestedVpLayout WhpNestedSvmManager::GetVpLayout(uint32_t VpIndex) const noexcept {
    NestedVpLayout L{};
    if (!BaseMem_ || VpIndex >= kWhpNestedMaxVps) return L;
    const uint64_t VpOff = kWhpNestedVpAreaOffset + static_cast<uint64_t>(VpIndex) * kWhpNestedVpAreaStride;
    const uint64_t VpGpa = kWhpNestedSvmBaseGpa + VpOff;
    L.Vmcb = reinterpret_cast<SvmVmcb*>(BaseMem_ + VpOff + kWhpNestedVpVmcbOffset);
    L.VmcbGpa = VpGpa + kWhpNestedVpVmcbOffset;
    L.HsaveGpa = VpGpa + kWhpNestedVpHsaveOffset;
    L.L1StackTop = VpGpa + kWhpNestedVpStackTopOff;
    L.L1InitRip = VpGpa + kWhpNestedVpCodeOffset;
    L.L1InitTrapRip = L.L1InitRip + kL1TrampInitTrapOff;
    L.L1LoopRip = L.L1InitRip + kL1TrampLoopOff;
    L.L1VmexitTrapRip = L.L1InitRip + kL1TrampVmexitTrapOff;
    return L;
}

bool WhpNestedSvmManager::EnsureVpColdInitialized(
    const WhpDynLoad::WhpApi& Api,
    WHV_PARTITION_HANDLE Part,
    uint32_t VpIndex,
    bool EnableOsxsave)
{
    if (!BaseMem_ || !Part || VpIndex >= kWhpNestedMaxVps) return false;
    const uint32_t Bit = 1u << VpIndex;
    if ((VpColdInitMask_.load(std::memory_order_acquire) & Bit) != 0u) {
        return true;
    }

    std::lock_guard<std::mutex> Lock(ColdInitMu_);
    if ((VpColdInitMask_.load(std::memory_order_acquire) & Bit) != 0u) {
        return true;
    }

    const NestedVpLayout L = GetVpLayout(VpIndex);
    ResetVmcbDefaults(L.Vmcb);

    // Enable OSXSAVE in L1 CR4 when supported so SetVpU64(WHvX64RegisterXCr0, 0x7) succeeds for L2 AVX2.
    const uint64_t L1Cr4 = 0x06F8ULL | (EnableOsxsave ? (1ULL << 18) : 0ULL);

    const WHV_REGISTER_NAME Names[15] = {
        WHvX64RegisterCr0,  WHvX64RegisterCr3,  WHvX64RegisterCr4,  WHvX64RegisterEfer,
        WHvX64RegisterCs,   WHvX64RegisterSs,   WHvX64RegisterDs,   WHvX64RegisterEs,
        WHvX64RegisterFs,   WHvX64RegisterGs,   WHvX64RegisterTr,
        WHvX64RegisterRip,  WHvX64RegisterRsp,  WHvX64RegisterRflags,
        WHvRegisterInternalActivityState,
    };
    WHV_REGISTER_VALUE Vals[15]{};
    Vals[0].Reg64  = 0x80050033ULL;
    Vals[1].Reg64  = kWhpNestedSvmBaseGpa;
    Vals[2].Reg64  = L1Cr4;
    Vals[3].Reg64  = 0x0D01ULL;
    Vals[4]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x08u, 0xA09Bu);
    Vals[5]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x10u, 0xC093u);
    Vals[6]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x10u, 0xC093u);
    Vals[7]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x10u, 0xC093u);
    Vals[8]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x10u, 0xC093u);
    Vals[9]        = MakeWhpSeg(0, 0xFFFFFFFFu, 0x10u, 0xC093u);
    Vals[10]       = MakeWhpSeg(0, 0x67u, 0x18u, 0x008Bu);
    Vals[11].Reg64 = L.L1InitRip;
    Vals[12].Reg64 = L.L1StackTop;
    Vals[13].Reg64 = 0x2ULL;
    // Clear StartupSuspend (Wait-for-SIPI) set on APs (VP >= 1) under LocalApicEmulationMode=XApic.
    Vals[14].InternalActivity.AsUINT64 = 0ULL;

    HRESULT Hr = Api.SetVirtualProcessorRegisters(Part, VpIndex, Names, 15, Vals);
    if (FAILED(Hr) && EnableOsxsave) {
        // Retry without OSXSAVE if host rejected bit 18.
        Vals[2].Reg64 = 0x06F8ULL;
        Hr = Api.SetVirtualProcessorRegisters(Part, VpIndex, Names, 15, Vals);
    }
    if (FAILED(Hr)) {
        Logger::Log("{RED}[WHP-SVM] ColdInit SetRegs(vp=%u) failed: hr=0x%08lX{RESET}\n", VpIndex, Hr);
        return false;
    }

    WHV_RUN_VP_EXIT_CONTEXT Ex{};
    for (int Attempt = 0; Attempt < 8; ++Attempt) {
        std::memset(&Ex, 0, sizeof(Ex));
        Hr = Api.RunVirtualProcessor(Part, VpIndex, &Ex, sizeof(Ex));
        if (FAILED(Hr)) {
            Logger::Log("{RED}[WHP-SVM] ColdInit RunVp(vp=%u) failed: hr=0x%08lX{RESET}\n", VpIndex, Hr);
            return false;
        }
        if (Ex.ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
            Ex.IoPortAccess.PortNumber == kWhpNestedTrapPort &&
            Ex.VpContext.Rip == L.L1InitTrapRip) {
            break;
        }
        if (Ex.ExitReason == WHvRunVpExitReasonX64Cpuid) {
            const WHV_REGISTER_NAME RipN = WHvX64RegisterRip;
            WHV_REGISTER_VALUE RipV{};
            RipV.Reg64 = Ex.VpContext.Rip + (Ex.VpContext.InstructionLength ? Ex.VpContext.InstructionLength : 2u);
            Api.SetVirtualProcessorRegisters(Part, VpIndex, &RipN, 1, &RipV);
            continue;
        }
        Logger::Log("{RED}[WHP-SVM] ColdInit unexpected exit (vp=%u): reason=0x%x rip=0x%llx (expect 0x%llx){RESET}\n",
            VpIndex, (unsigned)Ex.ExitReason, (unsigned long long)Ex.VpContext.Rip,
            (unsigned long long)L.L1InitTrapRip);
        return false;
    }

    if (Ex.ExitReason != WHvRunVpExitReasonX64IoPortAccess || Ex.VpContext.Rip != L.L1InitTrapRip) {
        Logger::Log("{RED}[WHP-SVM] ColdInit did not reach init trap (vp=%u){RESET}\n", VpIndex);
        return false;
    }

    const WHV_REGISTER_NAME RipName = WHvX64RegisterRip;
    WHV_REGISTER_VALUE LoopRipVal{};
    LoopRipVal.Reg64 = L.L1LoopRip;
    Hr = Api.SetVirtualProcessorRegisters(Part, VpIndex, &RipName, 1, &LoopRipVal);
    if (FAILED(Hr)) {
        Logger::Log("{RED}[WHP-SVM] ColdInit park-at-loop(vp=%u) failed: hr=0x%08lX{RESET}\n", VpIndex, Hr);
        return false;
    }

    VpColdInitMask_.fetch_or(Bit, std::memory_order_release);
    return true;
}

} // namespace KevlarBackend
