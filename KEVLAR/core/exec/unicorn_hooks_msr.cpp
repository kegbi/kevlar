#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/exception/seh_dispatch.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <intrin.h>


static int ZydisRegToUc(ZydisRegister Reg) {
    switch (Reg) {
    case ZYDIS_REGISTER_RAX: case ZYDIS_REGISTER_EAX: return UC_X86_REG_RAX;
    case ZYDIS_REGISTER_RCX: case ZYDIS_REGISTER_ECX: return UC_X86_REG_RCX;
    case ZYDIS_REGISTER_RDX: case ZYDIS_REGISTER_EDX: return UC_X86_REG_RDX;
    case ZYDIS_REGISTER_RBX: case ZYDIS_REGISTER_EBX: return UC_X86_REG_RBX;
    case ZYDIS_REGISTER_RSP: case ZYDIS_REGISTER_ESP: return UC_X86_REG_RSP;
    case ZYDIS_REGISTER_RBP: case ZYDIS_REGISTER_EBP: return UC_X86_REG_RBP;
    case ZYDIS_REGISTER_RSI: case ZYDIS_REGISTER_ESI: return UC_X86_REG_RSI;
    case ZYDIS_REGISTER_RDI: case ZYDIS_REGISTER_EDI: return UC_X86_REG_RDI;
    case ZYDIS_REGISTER_R8:  case ZYDIS_REGISTER_R8D:  return UC_X86_REG_R8;
    case ZYDIS_REGISTER_R9:  case ZYDIS_REGISTER_R9D:  return UC_X86_REG_R9;
    case ZYDIS_REGISTER_R10: case ZYDIS_REGISTER_R10D: return UC_X86_REG_R10;
    case ZYDIS_REGISTER_R11: case ZYDIS_REGISTER_R11D: return UC_X86_REG_R11;
    case ZYDIS_REGISTER_R12: case ZYDIS_REGISTER_R12D: return UC_X86_REG_R12;
    case ZYDIS_REGISTER_R13: case ZYDIS_REGISTER_R13D: return UC_X86_REG_R13;
    case ZYDIS_REGISTER_R14: case ZYDIS_REGISTER_R14D: return UC_X86_REG_R14;
    case ZYDIS_REGISTER_R15: case ZYDIS_REGISTER_R15D: return UC_X86_REG_R15;
    default: return 0;
    }
}

static uint64_t ComputeEffectiveAddress(uc_engine* Uc, ZydisDecodedOperand* Op, ZydisDecodedInstruction* Instr, uint64_t InstrAddr) {
    if (Op->type != ZYDIS_OPERAND_TYPE_MEMORY) return 0;

    uint64_t BaseVal = 0;
    uint64_t IndexVal = 0;

    if (Op->mem.base != ZYDIS_REGISTER_NONE) {
        if (Op->mem.base == ZYDIS_REGISTER_RIP) {
            BaseVal = InstrAddr + Instr->length;
        } else {
            int UcReg = ZydisRegToUc(Op->mem.base);
            if (UcReg) uc_reg_read(Uc, UcReg, &BaseVal);
        }
    }

    if (Op->mem.index != ZYDIS_REGISTER_NONE) {
        int UcReg = ZydisRegToUc(Op->mem.index);
        if (UcReg) uc_reg_read(Uc, UcReg, &IndexVal);
    }

    int64_t Disp = Op->mem.disp.has_displacement ? Op->mem.disp.value : 0;

    return BaseVal + IndexVal * Op->mem.scale + (uint64_t)Disp;
}

static std::unordered_map<uint32_t, uint64_t> MsrStore;
static std::unordered_map<uc_engine*, std::unordered_map<uint32_t, uint64_t>> EngineMsrStore;
static std::unordered_map<uint32_t, int64_t> MsrCounterBias;
static std::mutex MsrStoreLock;

namespace {
bool IsCanonicalMsrVa(uint64_t Va) {
    int64_t Top = ((int64_t)Va) >> 47;
    return Top == 0 || Top == -1;
}

void GetEffectiveCpuVendorAndHv(bool& OutIsIntel, bool& OutIsAmd, bool& OutHvPresent) {
    static const std::string sHostVendor = []() {
        int HostLeaf0[4] = {};
        __cpuid(HostLeaf0, 0);
        char HostVendorBuf[13] = {};
        memcpy(HostVendorBuf + 0, &HostLeaf0[1], 4);
        memcpy(HostVendorBuf + 4, &HostLeaf0[3], 4);
        memcpy(HostVendorBuf + 8, &HostLeaf0[2], 4);
        return std::string(HostVendorBuf, 12);
    }();
    std::string_view EffVendor = sHostVendor;
    const auto& Prof = KevlarTelemetry::GetProfileRef();
    if (Prof.Loaded && Prof.CpuVendor.size() >= 12) {
        EffVendor = std::string_view(Prof.CpuVendor).substr(0, 12);
    } else if (UnicornEmu::IntelCpuSpoofEnabled) {
        EffVendor = "GenuineIntel";
    }
    OutIsIntel = (EffVendor == "GenuineIntel");
    OutIsAmd = (EffVendor == "AuthenticAMD");
    OutHvPresent = (Prof.Loaded && Prof.HypervisorPresentSet) ? Prof.HypervisorPresent : false;
}

uint32_t ReadEngineCpuNumber(uc_engine* Uc) {
    if (!Uc) return 0;
    uint64_t GsBase = 0;
    if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
        if (const auto* HostNum = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL))
            return *HostNum;
    }
    return 0;
}

bool IsPerEngineMsr(uint32_t MsrId) {
    return MsrId == 0x1Bu ||
           MsrId == 0x48u ||
           MsrId == 0x1C8u ||
           MsrId == 0x1C9u ||
           MsrId == 0x1D9u ||
           MsrId == 0xC0000100u ||
           MsrId == 0xC0000101u ||
           MsrId == 0xC0000102u ||
           MsrId == 0xC0000103u;
}

bool IsValidEmulatedMsr(uint32_t MsrId, bool IsWrite, uint64_t WriteVal = 0) {
    bool EffIsIntel = false, EffIsAmd = false, HvPresent = false;
    GetEffectiveCpuVendorAndHv(EffIsIntel, EffIsAmd, HvPresent);

    if (IsWrite) {
        if (MsrId == 0xC0000082u || MsrId == 0xC0000083u ||
            MsrId == 0xC0000100u || MsrId == 0xC0000101u || MsrId == 0xC0000102u) {
            if (!IsCanonicalMsrVa(WriteVal))
                return false;
        }
        // Architectural read-only MSRs fault on WRMSR
        if (MsrId == 0xCEu || MsrId == 0xFEu || MsrId == 0x10Au ||
            (MsrId >= 0x480u && MsrId <= 0x493u)) {
            return false;
        }
    }

    // Hypervisor synthetic MSR range (0x40000000..0x400001FF) faults with #GP(0) on bare metal
    if (MsrId >= 0x40000000u && MsrId <= 0x4FFFFFFFu) {
        return HvPresent && MsrId <= 0x40000105u;
    }

    // Intel-only VMX, LBR select/TOS, & Intel PT MSRs
    if ((MsrId >= 0x480u && MsrId <= 0x493u) ||
        (MsrId >= 0x560u && MsrId <= 0x58Fu) ||
        MsrId == 0xCEu || MsrId == 0x10Au || MsrId == 0x122u ||
        MsrId == 0x1C8u || MsrId == 0x1C9u) {
        return EffIsIntel;
    }

    // AMD-only SVM / MSRC001_xxxx MSRs
    if ((MsrId >= 0xC0010000u && MsrId <= 0xC0010141u) ||
        (MsrId >= 0xC0011000u && MsrId <= 0xC001103Fu)) {
        return EffIsAmd;
    }

    // Standard x86-64 architectural / MTRR / Perf / APIC / Syscall MSRs
    if (MsrId == 0x10u || MsrId == 0x1Bu || MsrId == 0x2Au || MsrId == 0x2Cu ||
        MsrId == 0x3Au || MsrId == 0x48u || MsrId == 0x49u || MsrId == 0x79u ||
        MsrId == 0x8Bu || (MsrId >= 0xC1u && MsrId <= 0xC8u) ||
        MsrId == 0xE7u || MsrId == 0xE8u || MsrId == 0xFEu ||
        (MsrId >= 0x174u && MsrId <= 0x17Au) ||
        (MsrId >= 0x186u && MsrId <= 0x189u) ||
        MsrId == 0x1A0u || MsrId == 0x1B0u || MsrId == 0x1B1u ||
        MsrId == 0x1D9u || (MsrId >= 0x1DBu && MsrId <= 0x1DEu) ||
        (MsrId >= 0x200u && MsrId <= 0x2FFu) ||
        (MsrId >= 0x309u && MsrId <= 0x30Cu) ||
        (MsrId >= 0x38Du && MsrId <= 0x392u) ||
        (MsrId >= 0x680u && MsrId <= 0x6DFu) ||
        (MsrId >= 0x802u && MsrId <= 0x83Fu) ||
        (MsrId >= 0xC0000080u && MsrId <= 0xC0000084u) ||
        (MsrId >= 0xC0000100u && MsrId <= 0xC0000104u)) {
        return true;
    }

    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    return MsrStore.contains(MsrId);
}

void DispatchMsrGpFault(uc_engine* Uc, uint32_t MsrId, bool IsWrite, uint64_t Rip) {
    Logger::Log("{MAG}[%s #GP] invalid/unsupported MSR 0x%x @ RIP=0x%llx - dispatching STATUS_PRIVILEGED_INSTRUCTION{RESET}\n",
        IsWrite ? "WRMSR" : "RDMSR", MsrId, Rip);
    if (SehDispatch::DispatchException(Uc, STATUS_PRIVILEGED_INSTRUCTION, 0)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        return;
    }
    Logger::Log("{RED}[%s #GP] unhandled MSR 0x%x fault at RIP=0x%llx - stopping emulation{RESET}\n",
        IsWrite ? "WRMSR" : "RDMSR", MsrId, Rip);
    if (Uc == UnicornEmu::PrimaryEngine) {
        KevlarGlobal::StopRequested = true;
        KevlarGlobal::SetStopReason("unhandled_msr_gp");
    }
    uc_emu_stop(Uc);
}
} // namespace

void UnicornEmu::InitMsrStore() {
    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    MsrCounterBias.clear();
    EngineMsrStore.clear();
    MsrStore = {
        { 0x3A,        0x1 },
        { 0xFE,        0x508 },
        { 0x174,       0x10 },
        { 0x175,       0 },
        { 0x176,       0 },
        { 0x1C8,       0 },
        { 0x1C9,       0 },
        { 0x1D9,       0 },
        { 0x122,       0 },
        { 0x1DB,       0 },
        { 0x1DC,       0 },
        { 0x1DD,       0 },
        { 0x1DE,       0 },
        { 0x277,       0x0007040600070406ULL },
        { 0x2FF,       0xC06 },
        { 0xC0000082,  SYSMOD_BASE_UC + 0x411a00 },
        { 0xC0000080,  0xD01 },
        { 0xC0000081,  0x0023001000000000ULL },
        { 0xC0000083,  0 },
        { 0xC0000084,  0x4700 },
        { 0xC0000100,  0 },
        { 0xC0000102,  0 },
        { 0xC0000103,  0 },
        { 0x1B,        0xFEE00D00 },
        { 0x1A0,       0x850089 },
        { 0x48,        0 },
        { 0x10A,       0x1 },
        { 0x480,       0 },
        { 0x481,       0 },
        { 0x482,       0 },
        { 0x483,       0 },
        { 0x484,       0 },
        { 0x485,       0 },
        { 0x486,       0 },
        { 0x487,       0 },
        { 0x488,       0 },
        { 0x489,       0 },
        { 0x48A,       0 },
        { 0x48B,       0 },
        { 0x48C,       0 },
        { 0x48D,       0 },
        { 0xC0010114,  0 },
        { 0x570,       0 },
        { 0x571,       0 },
        { 0x572,       0 },
        { 0x560,       0 },
        { 0x561,       0 },
        { 0x580,       0 },
        { 0x581,       0 },
        { 0x582,       0 },
        { 0x583,       0 },
        { 0xCE,        0x00050A2200000000ULL },
        { 0x38D,       0x222 },
        { 0x38E,       0 },
        { 0x38F,       0x000000070000000FULL },
    };
}

void UnicornEmu::SetMsrValue(uint32_t MsrId, uint64_t Val) {
    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    MsrStore[MsrId] = Val;
}

void UnicornEmu::SetEngineMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t Val) {
    if (!Uc) return;
    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    EngineMsrStore[Uc][MsrId] = Val;
}

void UnicornEmu::ClearEngineMsrs(uc_engine* Uc) {
    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    if (!Uc) EngineMsrStore.clear();
    else EngineMsrStore.erase(Uc);
}

void UnicornEmu::ExportMsrSnapshot(
    uc_engine* Uc,
    std::vector<std::pair<uint32_t, uint64_t>>& OutGlobalMsrs,
    std::vector<std::pair<uint32_t, uint64_t>>& OutEngineMsrs,
    std::vector<std::pair<uint32_t, int64_t>>& OutMsrBiases)
{
    OutGlobalMsrs.clear();
    OutEngineMsrs.clear();
    OutMsrBiases.clear();
    std::lock_guard<std::mutex> Guard(MsrStoreLock);
    OutGlobalMsrs.reserve(MsrStore.size());
    for (const auto& [Id, Val] : MsrStore) {
        OutGlobalMsrs.emplace_back(Id, Val);
    }
    if (Uc) {
        auto EngIt = EngineMsrStore.find(Uc);
        if (EngIt != EngineMsrStore.end()) {
            OutEngineMsrs.reserve(EngIt->second.size());
            for (const auto& [Id, Val] : EngIt->second) {
                OutEngineMsrs.emplace_back(Id, Val);
            }
        }
    }
    OutMsrBiases.reserve(MsrCounterBias.size());
    for (const auto& [Id, Bias] : MsrCounterBias) {
        OutMsrBiases.emplace_back(Id, Bias);
    }
}

void UnicornEmu::ImportMsrSnapshot(
    uc_engine* Uc,
    const std::vector<std::pair<uint32_t, uint64_t>>& GlobalMsrs,
    const std::vector<std::pair<uint32_t, uint64_t>>& EngineMsrs,
    const std::vector<std::pair<uint32_t, int64_t>>& MsrBiases)
{
    {
        std::lock_guard<std::mutex> Guard(MsrStoreLock);
        for (const auto& [Id, Val] : GlobalMsrs) {
            MsrStore[Id] = Val;
        }
        if (Uc) {
            EngineMsrStore[Uc].clear();
            for (const auto& [Id, Val] : EngineMsrs) {
                EngineMsrStore[Uc][Id] = Val;
            }
        }
        MsrCounterBias.clear();
        for (const auto& [Id, Bias] : MsrBiases) {
            MsrCounterBias[Id] = Bias;
        }
    }
    if (Uc) {
        for (const auto& [Id, Val] : GlobalMsrs) {
            uc_x86_msr M{ Id, Val };
            uc_reg_write(Uc, UC_X86_REG_MSR, &M);
        }
        for (const auto& [Id, Val] : EngineMsrs) {
            uc_x86_msr M{ Id, Val };
            uc_reg_write(Uc, UC_X86_REG_MSR, &M);
        }
    }
}

bool UnicornEmu::TryGetMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t& OutVal) {
    if (!IsValidEmulatedMsr(MsrId, false))
        return false;
    OutVal = GetMsrValue(Uc, MsrId);
    return true;
}

bool UnicornEmu::TrySetMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t Val) {
    if (!IsValidEmulatedMsr(MsrId, true, Val))
        return false;
    if (Uc && IsPerEngineMsr(MsrId)) {
        SetEngineMsrValue(Uc, MsrId, Val);
    } else {
        SetMsrValue(MsrId, Val);
    }
    return true;
}

uint64_t UnicornEmu::GetMsrValue(uc_engine* Uc, uint32_t MsrId) {
    if (MsrId == 0x10) {
        return ReadMonotonicVirtualTsc();
    }
    if (MsrId == 0xE7 || MsrId == 0xE8 || (MsrId >= 0x309 && MsrId <= 0x30C) ||
        (MsrId >= 0xC1 && MsrId <= 0xC8)) {
        uint64_t Base = ReadMonotonicVirtualTsc();
        if (MsrId == 0x309 || MsrId == 0xC1) {
            Base = (Base * 3ULL) / 4ULL;
        } else if (MsrId >= 0xC3 && MsrId <= 0xC8) {
            Base = Base / 8ULL;
        }
        int64_t Bias = 0;
        {
            std::lock_guard<std::mutex> Guard(MsrStoreLock);
            auto It = MsrCounterBias.find(MsrId);
            if (It != MsrCounterBias.end()) Bias = It->second;
        }
        int64_t Res = (int64_t)Base + Bias;
        uint64_t Clamped = (Res > 1) ? (uint64_t)Res : 1ULL;
        if (MsrId != 0xE7 && MsrId != 0xE8) {
            Clamped &= 0x0000FFFFFFFFFFFFULL;
        }
        return Clamped ? Clamped : 1ULL;
    }
    if (MsrId == 0xC0000101 && Uc) {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0)
            return GsBase;
    }
    if (MsrId == 0xC0000100 && Uc) {
        uint64_t FsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_FS_BASE, &FsBase) == UC_ERR_OK && FsBase != 0)
            return FsBase;
    }
    if (Uc && IsPerEngineMsr(MsrId)) {
        {
            std::lock_guard<std::mutex> Guard(MsrStoreLock);
            auto EngIt = EngineMsrStore.find(Uc);
            if (EngIt != EngineMsrStore.end()) {
                auto ValIt = EngIt->second.find(MsrId);
                if (ValIt != EngIt->second.end())
                    return ValIt->second;
            }
            if (Uc != UnicornEmu::PrimaryEngine && UnicornEmu::PrimaryEngine != nullptr && ReadEngineCpuNumber(Uc) == 0u) {
                auto PrimIt = EngineMsrStore.find(UnicornEmu::PrimaryEngine);
                if (PrimIt != EngineMsrStore.end()) {
                    auto ValIt = PrimIt->second.find(MsrId);
                    if (ValIt != PrimIt->second.end())
                        return ValIt->second;
                }
            }
        }
        if (MsrId == 0xC0000103u) {
            return (uint64_t)ReadEngineCpuNumber(Uc);
        }
        if (MsrId == 0x1Bu) {
            uint32_t CpuNum = ReadEngineCpuNumber(Uc);
            return (CpuNum == 0) ? 0xFEE00D00ULL : 0xFEE00C00ULL;
        }
        if (MsrId == 0xC0000102u) {
            return 0ULL;
        }
    }
    {
        std::lock_guard<std::mutex> Guard(MsrStoreLock);
        auto It = MsrStore.find(MsrId);
        if (It != MsrStore.end()) {
            return It->second;
        }
    }
    if (Uc) {
        uc_x86_msr MsrVal{};
        MsrVal.rid = MsrId;
        if (uc_reg_read(Uc, UC_X86_REG_MSR, &MsrVal) == UC_ERR_OK) {
            return MsrVal.value;
        }
    }
    return 0;
}

static const char* GetMsrName(uint32_t Id) {
    switch (Id) {
    case 0x10: return "IA32_TIME_STAMP_COUNTER";
    case 0x1B: return "IA32_APIC_BASE";
    case 0x3A: return "IA32_FEATURE_CONTROL";
    case 0x48: return "IA32_SPEC_CTRL";
    case 0xCE: return "IA32_PLATFORM_INFO";
    case 0xE7: return "IA32_MPERF";
    case 0xE8: return "IA32_APERF";
    case 0x122: return "IA32_SGX_SVN_STATUS";
    case 0x174: return "IA32_SYSENTER_CS";
    case 0x175: return "IA32_SYSENTER_ESP";
    case 0x176: return "IA32_SYSENTER_EIP";
    case 0x1A0: return "IA32_MISC_ENABLE";
    case 0x1D9: return "IA32_DEBUGCTL";
    case 0x1DB: return "IA32_LASTBRANCH_FROMIP";
    case 0x1DC: return "IA32_LASTBRANCH_TOIP";
    case 0x1DD: return "IA32_LASTINT_FROMIP";
    case 0x1DE: return "IA32_LASTINT_TOIP";
    case 0x186: return "IA32_PERFEVTSEL0";
    case 0x187: return "IA32_PERFEVTSEL1";
    case 0x188: return "IA32_PERFEVTSEL2";
    case 0x189: return "IA32_PERFEVTSEL3";
    case 0xC1: return "IA32_PERFEVTCTR0";
    case 0xC2: return "IA32_PERFEVTCTR1";
    case 0x277: return "IA32_PAT";
    case 0x480: return "IA32_VMX_BASIC";
    case 0x481: return "IA32_VMX_PINBASED_CTLS";
    case 0x482: return "IA32_VMX_PROCBASED_CTLS";
    case 0x483: return "IA32_VMX_EXIT_CTLS";
    case 0x484: return "IA32_VMX_ENTRY_CTLS";
    case 0x485: return "IA32_VMX_MISC";
    case 0x486: return "IA32_VMX_CR0_FIXED0";
    case 0x487: return "IA32_VMX_CR0_FIXED1";
    case 0x488: return "IA32_VMX_CR4_FIXED0";
    case 0x489: return "IA32_VMX_CR4_FIXED1";
    case 0x48A: return "IA32_VMX_VMCS_ENUM";
    case 0x48B: return "IA32_VMX_PROCBASED_CTLS2";
    case 0x48C: return "IA32_VMX_EPT_VPID_CAP";
    case 0x48D: return "IA32_VMX_TRUE_PINBASED";
    case 0x10A: return "IA32_ARCH_CAPABILITIES";
    case 0x570: return "IA32_RTIT_CTL";
    case 0x571: return "IA32_RTIT_STATUS";
    case 0x572: return "IA32_RTIT_CR3_MATCH";
    case 0x560: return "IA32_RTIT_OUTPUT_BASE";
    case 0x561: return "IA32_RTIT_OUTPUT_MASK_PTRS";
    case 0x580: return "IA32_RTIT_ADDR0_A";
    case 0x581: return "IA32_RTIT_ADDR0_B";
    case 0x582: return "IA32_RTIT_ADDR1_A";
    case 0x583: return "IA32_RTIT_ADDR1_B";
    case 0x58F: return "IA32_RTIT_ADDR3_B";
    case 0x38D: return "IA32_FIXED_CTR_CTRL";
    case 0x38E: return "IA32_FIXED_CTR1";
    case 0x38F: return "IA32_PERF_GLOBAL_CTRL";
    case 0x309: return "IA32_FIXED_CTR0";
    case 0x30A: return "IA32_FIXED_CTR1";
    case 0x30B: return "IA32_FIXED_CTR2";
    case 0xC0000080: return "IA32_EFER";
    case 0xC0000081: return "IA32_STAR";
    case 0xC0000082: return "IA32_LSTAR";
    case 0xC0000083: return "IA32_CSTAR";
    case 0xC0000084: return "IA32_FMASK";
    case 0xC0000100: return "IA32_FS_BASE";
    case 0xC0000101: return "IA32_GS_BASE";
    case 0xC0000102: return "IA32_KERNEL_GS_BASE";
    case 0xC0000103: return "IA32_TSC_AUX";
    case 0xC0010114: return "VM_CR";
    default: return nullptr;
    }
}

static uint64_t SafeDriverRva(uint64_t Rip) {
	if (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL)
		return Rip - DRIVER_BASE_UC;
	return 0;
}

static void DetectionRecordRdmsr(uint32_t MsrId, uint64_t Value, uint64_t Rip) {
}
static void DetectionRecordWrmsr(uint32_t MsrId, uint64_t Value, uint64_t Rip) {
}

static bool DecodeMsrInstructionAt(uc_engine* Uc, uint64_t Addr, bool& IsRead, uint32_t& InstructionLen) {
    uint8_t Bytes[16] = {};
    if (uc_mem_read(Uc, Addr, Bytes, sizeof(Bytes)) != UC_ERR_OK)
        return false;

    size_t PrefixLen = 0;
    while (PrefixLen < sizeof(Bytes)) {
        uint8_t B = Bytes[PrefixLen];
        bool IsLegacyPrefix =
            B == 0xF0 || B == 0xF2 || B == 0xF3 ||
            B == 0x66 || B == 0x67 ||
            B == 0x2E || B == 0x36 || B == 0x3E || B == 0x26 || B == 0x64 || B == 0x65;
        bool IsRexPrefix = (B >= 0x40 && B <= 0x4F);
        if (!IsLegacyPrefix && !IsRexPrefix)
            break;
        PrefixLen++;
    }

    if (PrefixLen + 1 >= sizeof(Bytes))
        return false;

    if (Bytes[PrefixLen] != 0x0F)
        return false;

    uint8_t Op2 = Bytes[PrefixLen + 1];
    if (Op2 == 0x32) {
        IsRead = true;
        InstructionLen = (uint32_t)(PrefixLen + 2);
        return true;
    }
    if (Op2 == 0x30) {
        IsRead = false;
        InstructionLen = (uint32_t)(PrefixLen + 2);
        return true;
    }
    return false;
}

void UnicornEmu::Hooks::OnRdmsr(uc_engine* Uc, void* UserData) {
    (void)UserData;
    uint64_t Rcx = 0, Rip = 0;
    uint16_t Cs = 0x10;
    uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    uc_reg_read(Uc, UC_X86_REG_CS, &Cs);

    uint32_t MsrId = (uint32_t)Rcx;
    if ((Cs & 3u) != 0u) {
        DispatchMsrGpFault(Uc, MsrId, false, Rip);
        return;
    }
    KevlarTelemetry::RecordRdmsr(MsrId, (Rip >= DRIVER_BASE_UC) ? (Rip - DRIVER_BASE_UC) : Rip);

    if (!IsValidEmulatedMsr(MsrId, false)) {
        DispatchMsrGpFault(Uc, MsrId, false, Rip);
        return;
    }

    uint64_t Value = UnicornEmu::GetMsrValue(Uc, MsrId);

    if ((MsrId >= 0x480 && MsrId <= 0x48D) || MsrId == 0xC0010114) {
        Value = 0;
    }

    static std::atomic<uint64_t> RdmsrLogCount{ 0 };
    uint64_t LogIdx = RdmsrLogCount.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool ShouldLog = DiagnosticHooksEnabled || LogIdx <= 32 || (LogIdx % 4096 == 0);

    if (MsrId == 0x570 || MsrId == 0x571 || MsrId == 0x572 ||
        MsrId == 0x560 || MsrId == 0x561 ||
        (MsrId >= 0x580 && MsrId <= 0x58F)) {
        if (Value != 0) {
            UnicornEmu::IntelPtMsrActive.store(true, std::memory_order_relaxed);
        }
        if (ShouldLog) {
            const char* Name = GetMsrName(MsrId);
            Logger::Log("{RED}[RDMSR] {WHT}0x%x{RED} (%s) = 0x%llx @ RIP=0x%llx (drv+0x%llx) *** INTEL PT ***{RESET}\n",
                MsrId, Name ? Name : "???", Value, Rip, SafeDriverRva(Rip));
        }
    } else if (ShouldLog && MsrId >= 0x300 && MsrId <= 0x400) {
        const char* Name = GetMsrName(MsrId);
        Logger::Log("{YEL}[RDMSR] 0x%x (%s) = 0x%llx @ drv+0x%llx *** PERF COUNTERS ***{RESET}\n",
            MsrId, Name ? Name : "???", Value, SafeDriverRva(Rip));
    } else if (ShouldLog) {
        const char* Name = GetMsrName(MsrId);
        Logger::Log("{GRY}[RDMSR] 0x%x (%s) = 0x%llx @ drv+0x%llx{RESET}\n",
            MsrId, Name ? Name : "???", Value, SafeDriverRva(Rip));
    }

    uint64_t Eax = Value & 0xFFFFFFFF;
    uint64_t Edx = (Value >> 32) & 0xFFFFFFFF;
    uc_reg_write(Uc, UC_X86_REG_RAX, &Eax);
    uc_reg_write(Uc, UC_X86_REG_RDX, &Edx);

    DetectionRecordRdmsr(MsrId, Value, Rip);
}

void UnicornEmu::Hooks::OnWrmsr(uc_engine* Uc, void* UserData) {
    (void)UserData;
    uint64_t Rcx = 0, Rax = 0, Rdx = 0, Rip = 0;
    uint16_t Cs = 0x10;
    uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
    uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    uc_reg_read(Uc, UC_X86_REG_CS, &Cs);

    uint32_t MsrId = (uint32_t)Rcx;
    uint64_t Value = (Rax & 0xFFFFFFFF) | ((Rdx & 0xFFFFFFFF) << 32);

    if ((Cs & 3u) != 0u) {
        DispatchMsrGpFault(Uc, MsrId, true, Rip);
        return;
    }

    if (!IsValidEmulatedMsr(MsrId, true, Value)) {
        DispatchMsrGpFault(Uc, MsrId, true, Rip);
        return;
    }

    if (MsrId == 0x3A) {
        bool Locked = false;
        {
            std::lock_guard<std::mutex> Guard(MsrStoreLock);
            auto It = MsrStore.find(0x3A);
            Locked = (It != MsrStore.end() && (It->second & 1ULL) != 0ULL);
        }
        if (Locked) {
            DispatchMsrGpFault(Uc, MsrId, true, Rip);
            return;
        }
    }

    uint64_t StoreVal = Value;
    {
        uint64_t BaseCounter = 0;
        bool IsPerfCounter = (MsrId == 0xE7 || MsrId == 0xE8 ||
                              (MsrId >= 0x309 && MsrId <= 0x30C) ||
                              (MsrId >= 0xC1 && MsrId <= 0xC8));
        if (IsPerfCounter) {
            BaseCounter = ReadMonotonicVirtualTsc();
            if (MsrId == 0x309 || MsrId == 0xC1) BaseCounter = (BaseCounter * 3ULL) / 4ULL;
            else if (MsrId >= 0xC3 && MsrId <= 0xC8) BaseCounter = BaseCounter / 8ULL;
        }
        std::lock_guard<std::mutex> Guard(MsrStoreLock);
        if (MsrId == 0x3A) {
            StoreVal = Value;
            MsrStore[MsrId] = StoreVal;
        } else if (MsrId >= 0x480 && MsrId <= 0x48D) {
            StoreVal = 0;
            MsrStore[MsrId] = 0;
        } else if (MsrId == 0xC0010114) {
            StoreVal = 0;
            MsrStore[MsrId] = 0;
        } else if (IsPerfCounter) {
            MsrCounterBias[MsrId] = (int64_t)Value - (int64_t)BaseCounter;
            MsrStore[MsrId] = Value;
        } else if (Uc && IsPerEngineMsr(MsrId)) {
            EngineMsrStore[Uc][MsrId] = Value;
        } else {
            MsrStore[MsrId] = Value;
        }
    }
    if (MsrId == 0xC0000101) {
        uc_reg_write(Uc, UC_X86_REG_GS_BASE, &Value);
    } else if (MsrId == 0xC0000100) {
        uc_reg_write(Uc, UC_X86_REG_FS_BASE, &Value);
    }

    static std::atomic<uint64_t> WrmsrLogCount{ 0 };
    uint64_t LogIdx = WrmsrLogCount.fetch_add(1, std::memory_order_relaxed) + 1;
    const bool ShouldLog = DiagnosticHooksEnabled || LogIdx <= 32 || (LogIdx % 4096 == 0);

    if (MsrId == 0x570 || MsrId == 0x571 || MsrId == 0x572 ||
        MsrId == 0x560 || MsrId == 0x561 ||
        (MsrId >= 0x580 && MsrId <= 0x58F)) {
        if (Value != 0) {
            UnicornEmu::IntelPtMsrActive.store(true, std::memory_order_relaxed);
        }
        if (ShouldLog) {
            const char* Name = GetMsrName(MsrId);
            Logger::Log("{RED}[WRMSR] {WHT}0x%x{RED} (%s) = 0x%llx @ RIP=0x%llx (drv+0x%llx) *** INTEL PT WRITE ***{RESET}\n",
                MsrId, Name ? Name : "???", Value, Rip, SafeDriverRva(Rip));
        }
    } else if (ShouldLog && MsrId >= 0x300 && MsrId <= 0x400) {
        const char* Name = GetMsrName(MsrId);
        Logger::Log("{YEL}[WRMSR] 0x%x (%s) = 0x%llx @ drv+0x%llx *** PERF COUNTER WRITE ***{RESET}\n",
            MsrId, Name ? Name : "???", Value, SafeDriverRva(Rip));
    } else if (ShouldLog) {
        const char* Name = GetMsrName(MsrId);
        Logger::Log("{GRY}[WRMSR] 0x%x (%s) = 0x%llx @ drv+0x%llx{RESET}\n",
            MsrId, Name ? Name : "???", Value, SafeDriverRva(Rip));
    }

    {
        uc_x86_msr MsrVal;
        MsrVal.rid = MsrId;
        MsrVal.value = StoreVal;
        uc_reg_write(Uc, UC_X86_REG_MSR, &MsrVal);
    }

    DetectionRecordWrmsr(MsrId, Value, Rip);
}

void UnicornEmu::Hooks::OnMsrFallback(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    (void)Size;
    bool IsRead = false;
    uint32_t InstructionLen = 0;
    if (!DecodeMsrInstructionAt(Uc, Addr, IsRead, InstructionLen))
        return;

    if (IsRead && UnicornEmu::RdmsrInsnHookSupported)
        return;
    if (!IsRead && UnicornEmu::WrmsrInsnHookSupported)
        return;

    if (IsRead)
        Hooks::OnRdmsr(Uc, UserData);
    else
        Hooks::OnWrmsr(Uc, UserData);

    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;

    uint64_t NextRip = Addr + InstructionLen;
    uc_reg_write(Uc, UC_X86_REG_RIP, &NextRip);
    uint64_t Rflags = 0;
    if (uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags) == UC_ERR_OK && (Rflags & 0x100ULL) != 0ULL) {
        Rflags &= ~0x100ULL;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);
        uint64_t Dr6 = 0xFFFF0FF0ULL;
        uc_reg_read(Uc, UC_X86_REG_DR6, &Dr6);
        Dr6 = (Dr6 & ~0xFULL) | 0x4000ULL;
        uc_reg_write(Uc, UC_X86_REG_DR6, &Dr6);
        if (SehDispatch::DispatchException(Uc, 0x80000004u /*STATUS_SINGLE_STEP*/, NextRip, 0ULL)) {
            uint64_t TargetRip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
            uc_emu_stop(Uc);
            return;
        }
    }

    static std::atomic<uint64_t> FallbackHitCount{0};
    uint64_t CurFallback = FallbackHitCount.fetch_add(1, std::memory_order_relaxed) + 1;
    if (CurFallback <= 40 || (CurFallback % 2000 == 0)) {
        uint64_t DriverRva = (Addr >= DRIVER_BASE_UC) ? (Addr - DRIVER_BASE_UC) : Addr;
        Logger::Log("{MAG}[MSR FALLBACK] %s at drv+0x%llx len=%u hits=%llu{RESET}\n",
            IsRead ? "RDMSR" : "WRMSR", DriverRva, InstructionLen, CurFallback);
    }
}
