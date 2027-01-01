#include "include/unaligned_io.h"
#include "core/exception/seh_dispatch.h"
#include "core/exception/seh_unwind_helpers.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include <Logger/Logger.h>
#include <windows.h>

uint32_t SehDispatch::IntNoToExceptionCode(uint32_t IntNo) {
    switch (IntNo) {
    case 0x00: return STATUS_INTEGER_DIVIDE_BY_ZERO;
    case 0x01: return STATUS_SINGLE_STEP_EX;
    case 0x03: return STATUS_BREAKPOINT_EX;
    case 0x04: return STATUS_INTEGER_OVERFLOW_EX;
    case 0x05: return 0xC000008Cu; // STATUS_ARRAY_BOUNDS_EXCEEDED
    case 0x06: return STATUS_ILLEGAL_INSTRUCTION_EX;
    case 0x0D: return STATUS_PRIVILEGED_INSTRUCTION;
    case 0x0E: return STATUS_ACCESS_VIOLATION_EX;
    case 0x11: return STATUS_DATATYPE_MISALIGNMENT;
    case 0x13: return 0xC00002B5u; // STATUS_FLOAT_MULTIPLE_TRAPS
    case 0x29: return STATUS_FAST_FAIL_EXCEPTION;
    case 0x2C: return STATUS_ASSERTION_FAILURE;
    default:   return 0xC0000005;
    }
}

namespace SehDetail {

bool FindModuleForAddress(uint64_t UcAddr, uint64_t& OutUcBase, uint64_t& OutSize, uint8_t** OutHostBase) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (UcAddr >= Region.UcBase && UcAddr < Region.UcBase + Region.Size && Region.HostPtr) {
            *OutHostBase = (uint8_t*)Region.HostPtr;
            OutUcBase = Region.UcBase;
            OutSize = Region.Size;
            return true;
        }
    }

    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (UcAddr >= Mod.UcBase && UcAddr < Mod.UcBase + Mod.Size) {
            void* HostAddr = UnicornMem::UcToHost(Mod.UcBase);
            if (HostAddr) {
                *OutHostBase = (uint8_t*)HostAddr;
                OutUcBase = Mod.UcBase;
                OutSize = Mod.Size;
                return true;
            }
        }
    }

    return false;
}

static bool GetExceptionDirectory(uint8_t* HostImageBase, uint64_t ImageSize, uint32_t& OutRva, uint32_t& OutSize) {
    if (!HostImageBase || ImageSize < sizeof(IMAGE_DOS_HEADER)) return false;
    auto Dos = (PIMAGE_DOS_HEADER)HostImageBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE ||
        Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > ImageSize)
        return false;

    auto Nt = (PIMAGE_NT_HEADERS64)(HostImageBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE ||
        Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    auto& ExDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!ExDir.VirtualAddress || ExDir.Size < sizeof(RUNTIME_FUNCTION_ENTRY) ||
        ExDir.VirtualAddress >= ImageSize ||
        ExDir.Size > ImageSize - ExDir.VirtualAddress)
        return false;

    OutRva = ExDir.VirtualAddress;
    OutSize = ExDir.Size;
    return true;
}


static DiagRejectReason ClassifyRejectReason(uint64_t Addr) {
    if (Addr == 0) return REJECT_SMALL_INT;
    if (Addr == SENTINEL_RET_ADDR) return REJECT_SENTINEL;
    if (Addr < 0xFFFFF00000000000ULL) {
        if (Addr < 0x1000) return REJECT_SMALL_INT;
        if (Addr >= KUSD_BASE_UC && Addr < KUSD_BASE_UC + 0x1000) return REJECT_KUSER_SHARED_DATA;
        if (Addr >= HYPERVISOR_SHARED_PAGE_BASE_UC && Addr < HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000) return REJECT_HYPERVISOR_SHARED_PAGE;
        if (Addr >= POOL_BASE_UC && Addr < POOL_BASE_UC + 0x200000000ULL) return REJECT_POOL;
        if (Addr >= STACK_BASE_UC && Addr < STACK_BASE_UC + STACK_SIZE_UC) return REJECT_STACK;
        if (Addr >= SENTINEL_BASE_UC && Addr < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) return REJECT_SENTINEL;
        if (DiagCenter::Instance().IsStringLikeData(Addr)) return REJECT_STRING_LIKE;
        if (Addr >= 0xFFFF800000000000ULL) return REJECT_UNMAPPED;
        return REJECT_NON_CANONICAL;
    }
    if (!DiagCenter::Instance().IsCanonicalKernelVa(Addr)) return REJECT_NON_CANONICAL;
    uint64_t UcBase = 0, ModSize = 0;
    uint8_t* HostBase = nullptr;
    if (!FindModuleForAddress(Addr, UcBase, ModSize, &HostBase)) {
        uint64_t NearestDist = 0xFFFFFFFFFFFFFFFFULL;
        {
            std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
            for (auto& Region : UnicornEmu::MappedRegions) {
                uint64_t Dist = (Addr > Region.UcBase) ? (Addr - Region.UcBase - Region.Size) : (Region.UcBase - Addr);
                if (Dist < NearestDist) NearestDist = Dist;
            }
        }
        if (NearestDist > 0x10000000) return REJECT_FAR_FROM_MODULES;
        return REJECT_NO_MODULE;
    }
    return REJECT_OK;
}

bool IsValidCodeAddress(uint64_t Addr) {
    if (Addr == 0 || Addr == SENTINEL_RET_ADDR) return false;
    if (Addr >= SENTINEL_BASE_UC && Addr < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) return false;
    if (Addr >= 0x0000800000000000ULL && Addr < 0xFFFF800000000000ULL) return false;

    uint64_t UcBase = 0, ModSize = 0;
    uint8_t* HostBase = nullptr;
    if (FindModuleForAddress(Addr, UcBase, ModSize, &HostBase)) {
        uint32_t Perms = UnicornMem::GetPageProtection(Addr & ~0xFFFULL, UC_PROT_ALL);
        if (Perms & UC_PROT_EXEC) {
            return true;
        }
        return false;
    }
    return false;
}

static bool IsCallInstructionBefore(uint8_t* HostBase, uint64_t ModSize, uint32_t CandidateRva) {
    if (CandidateRva < 2) return false;

    uint8_t* Code = HostBase;

    if (CandidateRva >= 5) {
        uint8_t Op = Code[CandidateRva - 5];
        if (Op == 0xE8)
            return true;
    }

    for (int Back = 2; Back <= 7 && Back <= (int)CandidateRva; Back++) {
        uint32_t Pos = CandidateRva - Back;
        uint8_t* P = Code + Pos;

        int Idx = 0;
        int Len = Back;

        while (Idx < Len - 1 && (P[Idx] & 0xF0) == 0x40)
            Idx++;

        if (Idx < Len && P[Idx] == 0xFF) {
            if (Idx + 1 < Len) {
                uint8_t ModRm = P[Idx + 1];
                uint8_t RegField = (ModRm >> 3) & 7;
                if (RegField == 2 || RegField == 3)
                    return true;
            }
        }
    }

    return false;
}

bool ScanStackForReturnAddress(uc_engine* Uc, uint64_t StartRsp, uint64_t* OutAddr, uint64_t* OutNewRsp) {
    uint64_t FallbackAddr = 0;
    uint64_t FallbackRsp = 0;
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    constexpr uint64_t kScanSpan = 0x20000ULL;
    constexpr uint64_t kChunkBytes = 0x1000ULL;
    uint8_t ChunkBuf[kChunkBytes];
    bool StopScan = false;
    for (uint64_t ChunkOff = 0; ChunkOff < kScanSpan && !StopScan; ChunkOff += kChunkBytes) {
        size_t ValidBytes = 0;
        if (uc_mem_read(Uc, StartRsp + ChunkOff, ChunkBuf, kChunkBytes) == UC_ERR_OK) {
            ValidBytes = (size_t)kChunkBytes;
        } else {
            for (uint64_t Sub = 0; Sub < kChunkBytes; Sub += 8) {
                if (uc_mem_read(Uc, StartRsp + ChunkOff + Sub, ChunkBuf + Sub, 8) != UC_ERR_OK) {
                    StopScan = true;
                    break;
                }
                ValidBytes += 8;
            }
        }
        for (size_t Sub = 0; Sub + 8 <= ValidBytes; Sub += 8) {
            const uint64_t Offset = ChunkOff + Sub;
            uint64_t Candidate = 0;
            memcpy(&Candidate, ChunkBuf + Sub, 8);

            uint64_t UcBase = 0, ModSize = 0;
            uint8_t* HostBase = nullptr;
            bool IsValidCode = false;
            if (Candidate != 0 && Candidate != SENTINEL_RET_ADDR &&
                !(Candidate >= SENTINEL_BASE_UC && Candidate < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) &&
                !(Candidate >= 0x0000800000000000ULL && Candidate < 0xFFFF800000000000ULL) &&
                FindModuleForAddress(Candidate, UcBase, ModSize, &HostBase)) {
                uint32_t Perms = UnicornMem::GetPageProtection(Candidate & ~0xFFFULL, UC_PROT_ALL);
                IsValidCode = (Perms & UC_PROT_EXEC) != 0;
            }

            if (!IsValidCode) {
                if (DIAG_IS_ENABLED() && Candidate != 0) {
                    DiagRejectReason Reason = ClassifyRejectReason(Candidate);
                    if (Reason != REJECT_SMALL_INT || (Candidate & ~0xFFFULL) != 0) {
                        StackRejectEvent Ev = {};
                        Ev.Sequence = DIAG_SEQ;
                        Ev.Value = Candidate;
                        Ev.StackSlot = StartRsp + Offset;
                        Ev.Reason = Reason;
                        Ev.Rip = Rip;
                        uint64_t TmpBase = 0;
                        uint32_t TmpRva = 0;
                        DiagCenter::Instance().ResolveVaToModule(Rip, TmpBase, TmpRva, Ev.ModuleName, sizeof(Ev.ModuleName));
                        Ev.ModuleRva = TmpRva;
                        DiagCenter::Instance().EmitRejectReason(Reason, Ev.ReasonStr, sizeof(Ev.ReasonStr));
                        DIAG_STACK_REJECT(Ev);
                    }
                }
                continue;
            }

            uint32_t CandidateRva = (uint32_t)(Candidate - UcBase);
            RUNTIME_FUNCTION_ENTRY* RtFunc = SehDispatch::FindRuntimeFunction(HostBase, ModSize, CandidateRva);
            if (!RtFunc)
                continue;

            if (CandidateRva == RtFunc->BeginAddress)
                continue;

            if (!FallbackAddr) {
                FallbackAddr = Candidate;
                FallbackRsp = StartRsp + Offset + 8;
            }

            if (!IsCallInstructionBefore(HostBase, ModSize, CandidateRva))
                continue;

            if (DIAG_IS_ENABLED()) {
                StackAcceptEvent Ev = {};
                Ev.Sequence = DIAG_SEQ;
                Ev.Value = Candidate;
                Ev.StackSlot = StartRsp + Offset;
                Ev.Rip = Rip;
                uint64_t TmpBase = 0;
                uint32_t TmpRva = 0;
                DiagCenter::Instance().ResolveVaToModule(Rip, TmpBase, TmpRva, Ev.ModuleName, sizeof(Ev.ModuleName));
                Ev.ModuleRva = TmpRva;
                DiagCenter::Instance().ResolveVaToPeSection(Candidate, Ev.Section, sizeof(Ev.Section));
                Ev.Confidence = 100;
                DIAG_STACK_ACCEPT(Ev);
            }

            *OutAddr = Candidate;
            *OutNewRsp = StartRsp + Offset + 8;
            return true;
        }
    }

    if (FallbackAddr) {
        *OutAddr = FallbackAddr;
        *OutNewRsp = FallbackRsp;
        return true;
    }

    return false;
}

uint64_t SumUnwindStackAdjust(UNWIND_INFO_HEADER* UnwindInfo, UNWIND_CODE* Codes) {
    uint64_t StackAdjust = 0;
    for (int I = 0; I < UnwindInfo->CountOfCodes; I++) {
        switch (Codes[I].UnwindOp) {
        case UWOP_PUSH_NONVOL:
            StackAdjust += 8;
            break;
        case UWOP_ALLOC_LARGE:
            if (Codes[I].OpInfo == 0) {
                I++;
                if (I < UnwindInfo->CountOfCodes)
                    StackAdjust += *(uint16_t*)&Codes[I] * 8;
            } else {
                I += 2;
                if (I < UnwindInfo->CountOfCodes)
                    StackAdjust += *(uint32_t*)&Codes[I - 1];
            }
            break;
        case UWOP_ALLOC_SMALL:
            StackAdjust += (uint64_t)(Codes[I].OpInfo * 8 + 8);
            break;
        case UWOP_SET_FPREG:
            break;
        case UWOP_SAVE_NONVOL:
            I++;
            break;
        case UWOP_SAVE_NONVOL_FAR:
            I += 2;
            break;
        case UWOP_EPILOG:
        case UWOP_SPARE_CODE:
            break;
        case UWOP_SAVE_XMM128:
            I++;
            break;
        case UWOP_SAVE_XMM128_FAR:
            I += 2;
            break;
        case UWOP_PUSH_MACHFRAME:
            StackAdjust += (Codes[I].OpInfo ? 48 : 40);
            break;
        }
    }
    return StackAdjust;
}

uint64_t CalculateEstablishedFrameAt(
    uc_engine* Uc, uint64_t Rsp, bool CanUseRegisterState,
    UNWIND_INFO_HEADER* UnwindInfo, UNWIND_CODE* Codes) {

    uint8_t FrameReg = UnwindInfo->FrameRegisterOffset & 0x0F;
    uint8_t FrameOff = (UnwindInfo->FrameRegisterOffset >> 4) & 0x0F;

    if (FrameReg != 0 && CanUseRegisterState) {
        static const int RegMap[] = {
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
            UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
            UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
            UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        };

        uint64_t RegVal = 0;
        uc_reg_read(Uc, RegMap[FrameReg], &RegVal);
        return RegVal - (uint64_t)FrameOff * 16;
    }

    (void)Codes;
    return Rsp;
}

static const int kUcGprIds[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};

void ReadAllGprs(uc_engine* Uc, uint64_t Gprs[16]) {
    void* Ptrs[16];
    for (int I = 0; I < 16; I++) Ptrs[I] = &Gprs[I];
    uc_reg_read_batch(Uc, kUcGprIds, Ptrs, 16);
}

void WriteNonVolGprs(uc_engine* Uc, const uint64_t Gprs[16]) {
    static const int kNonVolIds[8] = {
        UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    };
    uint64_t Vals[8] = { Gprs[3], Gprs[5], Gprs[6], Gprs[7], Gprs[12], Gprs[13], Gprs[14], Gprs[15] };
    void* Ptrs[8] = { &Vals[0], &Vals[1], &Vals[2], &Vals[3], &Vals[4], &Vals[5], &Vals[6], &Vals[7] };
    uc_reg_write_batch(Uc, kNonVolIds, Ptrs, 8);
}

static int UnwindOpSlotCount(const UNWIND_CODE* Codes, int Idx, int TotalCodes) {
    uint8_t Op = Codes[Idx].UnwindOp;
    uint8_t Info = Codes[Idx].OpInfo;
    switch (Op) {
    case UWOP_ALLOC_LARGE:     return (Info == 0) ? 2 : 3;
    case UWOP_SAVE_NONVOL:     return 2;
    case UWOP_SAVE_NONVOL_FAR: return 3;
    case UWOP_SAVE_XMM128:     return 2;
    case UWOP_SAVE_XMM128_FAR: return 3;
    default:                   (void)TotalCodes; return 1;
    }
}

static const int kUcXmmIds[16] = {
    UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
    UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
    UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
    UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15,
};

static const int kUcDrIds[6] = {
    UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2,
    UC_X86_REG_DR3, UC_X86_REG_DR6, UC_X86_REG_DR7,
};

static void ApplySingleUnwindInfoCodes(
    uc_engine* Uc,
    UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t OffsetInFunc,
    bool FilterByPrologOffset,
    uint64_t& InOutRsp,
    uint64_t Gprs[16],
    bool* OutMachFrameTerminated = nullptr,
    uint64_t* OutMachRip = nullptr,
    uint64_t* OutMachRsp = nullptr)
{
    auto* Codes = (UNWIND_CODE*)(UnwindInfo + 1);
    const bool InProlog = FilterByPrologOffset && (OffsetInFunc < UnwindInfo->SizeOfProlog);
    const uint8_t PrologOff = InProlog ? (uint8_t)OffsetInFunc : 0xFFu;
    uint8_t FrameReg = UnwindInfo->FrameRegisterOffset & 0x0F;
    uint8_t FrameOff = (UnwindInfo->FrameRegisterOffset >> 4) & 0x0F;

    bool FpRegEstablished = (FrameReg != 0);
    if (FpRegEstablished && InProlog) {
        for (int K = 0; K < UnwindInfo->CountOfCodes; ) {
            int Slots = UnwindOpSlotCount(Codes, K, UnwindInfo->CountOfCodes);
            if (Codes[K].UnwindOp == UWOP_SET_FPREG && Codes[K].CodeOffset > PrologOff) {
                FpRegEstablished = false;
                break;
            }
            K += Slots;
        }
    }
    uint64_t SaveBase = FpRegEstablished ? (Gprs[FrameReg] - (uint64_t)FrameOff * 16ULL) : InOutRsp;

    for (int I = 0; I < UnwindInfo->CountOfCodes; ) {
        int Slots = UnwindOpSlotCount(Codes, I, UnwindInfo->CountOfCodes);
        if (I + Slots > UnwindInfo->CountOfCodes)
            break;
        if (InProlog && Codes[I].CodeOffset > PrologOff) {
            I += Slots;
            continue;
        }
        uint8_t Op = Codes[I].UnwindOp;
        uint8_t Info = Codes[I].OpInfo;
        switch (Op) {
        case UWOP_PUSH_NONVOL: {
            uint64_t Val = 0;
            if (uc_mem_read(Uc, InOutRsp, &Val, 8) == UC_ERR_OK) {
                Gprs[Info & 0xF] = Val;
            }
            InOutRsp += 8;
            break;
        }
        case UWOP_ALLOC_LARGE: {
            if (Info == 0) {
                if (I + 1 < UnwindInfo->CountOfCodes)
                    InOutRsp += (uint64_t)(*(uint16_t*)&Codes[I + 1]) * 8ULL;
            } else {
                if (I + 2 < UnwindInfo->CountOfCodes)
                    InOutRsp += (uint64_t)(*(uint32_t*)&Codes[I + 1]);
            }
            break;
        }
        case UWOP_ALLOC_SMALL: {
            InOutRsp += (uint64_t)(Info * 8 + 8);
            break;
        }
        case UWOP_SET_FPREG: {
            if (FpRegEstablished) {
                InOutRsp = Gprs[FrameReg] - (uint64_t)FrameOff * 16ULL;
            }
            break;
        }
        case UWOP_SAVE_NONVOL: {
            if (I + 1 < UnwindInfo->CountOfCodes) {
                uint64_t Off = (uint64_t)(*(uint16_t*)&Codes[I + 1]) * 8ULL;
                uint64_t Val = 0;
                if (uc_mem_read(Uc, SaveBase + Off, &Val, 8) == UC_ERR_OK)
                    Gprs[Info & 0xF] = Val;
            }
            break;
        }
        case UWOP_SAVE_NONVOL_FAR: {
            if (I + 2 < UnwindInfo->CountOfCodes) {
                uint64_t Off = (uint64_t)(*(uint32_t*)&Codes[I + 1]);
                uint64_t Val = 0;
                if (uc_mem_read(Uc, SaveBase + Off, &Val, 8) == UC_ERR_OK)
                    Gprs[Info & 0xF] = Val;
            }
            break;
        }
        case UWOP_EPILOG:
        case UWOP_SPARE_CODE:
            break;
        case UWOP_SAVE_XMM128: {
            if (I + 1 < UnwindInfo->CountOfCodes) {
                uint64_t Off = (uint64_t)(*(uint16_t*)&Codes[I + 1]) * 16ULL;
                uint8_t XmmBuf[16] = {};
                if (uc_mem_read(Uc, SaveBase + Off, XmmBuf, 16) == UC_ERR_OK) {
                    uc_reg_write(Uc, kUcXmmIds[Info & 0xF], XmmBuf);
                }
            }
            break;
        }
        case UWOP_SAVE_XMM128_FAR: {
            if (I + 2 < UnwindInfo->CountOfCodes) {
                uint64_t Off = (uint64_t)(*(uint32_t*)&Codes[I + 1]);
                uint8_t XmmBuf[16] = {};
                if (uc_mem_read(Uc, SaveBase + Off, XmmBuf, 16) == UC_ERR_OK) {
                    uc_reg_write(Uc, kUcXmmIds[Info & 0xF], XmmBuf);
                }
            }
            break;
        }
        case UWOP_PUSH_MACHFRAME: {
            const uint64_t FramePtr = InOutRsp + (Info ? 8ULL : 0ULL);
            uint64_t MachRip = 0;
            uint64_t MachRsp = 0;
            if (uc_mem_read(Uc, FramePtr + 0x00ULL, &MachRip, 8) == UC_ERR_OK &&
                uc_mem_read(Uc, FramePtr + 0x18ULL, &MachRsp, 8) == UC_ERR_OK) {
                InOutRsp = MachRsp;
                Gprs[4] = MachRsp;
                if (OutMachFrameTerminated) *OutMachFrameTerminated = true;
                if (OutMachRip) *OutMachRip = MachRip;
                if (OutMachRsp) *OutMachRsp = MachRsp;
                return;
            }
            InOutRsp += (Info ? 48ULL : 40ULL);
            break;
        }
        }
        I += Slots;
    }
    Gprs[4] = InOutRsp;
}

RUNTIME_FUNCTION_ENTRY* UnwindChainedPrefix(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t InOutGprs[16],
    UNWIND_INFO_HEADER** OutUnwindInfo, uint8_t* OutFlags,
    bool* OutMachFrameTerminated, uint64_t* OutMachRip, uint64_t* OutMachRsp)
{
    if (OutMachFrameTerminated) *OutMachFrameTerminated = false;
    if (OutMachRip) *OutMachRip = 0;
    if (OutMachRsp) *OutMachRsp = 0;
    RUNTIME_FUNCTION_ENTRY* Cur = RtFunc;
    uint32_t SeenUnwind[16] = {};
    int SeenCount = 0;
    for (int Step = 0; Step < 8 && Cur; ++Step) {
        if ((uint64_t)Cur->UnwindInfoAddress >= ModSize) break;
        bool Cycle = false;
        for (int S = 0; S < SeenCount; ++S) {
            if (SeenUnwind[S] == Cur->UnwindInfoAddress) { Cycle = true; break; }
        }
        if (Cycle) break;
        SeenUnwind[SeenCount++] = Cur->UnwindInfoAddress;

        UNWIND_INFO_HEADER* UnwindInfo = nullptr;
        uint8_t Version = 0, Flags = 0;
        uint32_t AlignedCodes = 0;
        if (!ValidateUnwindInfoHeader(HostBase, ModSize, Cur->UnwindInfoAddress,
                &UnwindInfo, &Version, &Flags, &AlignedCodes)) {
            break;
        }
        (void)Version;
        if (!(Flags & UNW_FLAG_CHAININFO)) {
            if (OutUnwindInfo) *OutUnwindInfo = UnwindInfo;
            if (OutFlags) *OutFlags = Flags;
            return Cur;
        }
        const bool FilterProlog = (Step == 0 && ControlPcRva != 0xFFFFFFFFu && ControlPcRva >= Cur->BeginAddress);
        const uint32_t OffInChunk = FilterProlog ? (ControlPcRva - Cur->BeginAddress) : 0xFFFFFFFFu;
        bool MachDone = false;
        uint64_t MachRip = 0, MachRsp = 0;
        ApplySingleUnwindInfoCodes(Uc, UnwindInfo, OffInChunk, FilterProlog, InOutRsp, InOutGprs,
            &MachDone, &MachRip, &MachRsp);
        if (MachDone) {
            if (OutMachFrameTerminated) *OutMachFrameTerminated = true;
            if (OutMachRip) *OutMachRip = MachRip;
            if (OutMachRsp) *OutMachRsp = MachRsp;
            if (OutUnwindInfo) *OutUnwindInfo = UnwindInfo;
            if (OutFlags) *OutFlags = Flags;
            return Cur;
        }

        Cur = (RUNTIME_FUNCTION_ENTRY*)((uint8_t*)(UnwindInfo + 1) + AlignedCodes * sizeof(UNWIND_CODE));
    }
    if (Cur) {
        UNWIND_INFO_HEADER* UnwindInfo = nullptr;
        uint8_t Flags = 0;
        if (ValidateUnwindInfoHeader(HostBase, ModSize, Cur->UnwindInfoAddress, &UnwindInfo, nullptr, &Flags, nullptr)) {
            if (OutUnwindInfo) *OutUnwindInfo = UnwindInfo;
            if (OutFlags) *OutFlags = Flags;
        }
    }
    return Cur;
}

static bool UnwindOneInfoChunk(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t Gprs[16],
    bool* OutMachFrameTerminated, uint64_t* OutMachRip, uint64_t* OutMachRsp) {
    RUNTIME_FUNCTION_ENTRY* Cur = RtFunc;
    uint32_t SeenUnwind[16] = {};
    int SeenCount = 0;
    for (int ChainSteps = 0; ChainSteps < 8 && Cur; ChainSteps++) {
        bool Cycle = false;
        for (int S = 0; S < SeenCount; ++S) {
            if (SeenUnwind[S] == Cur->UnwindInfoAddress) { Cycle = true; break; }
        }
        if (Cycle) break;
        SeenUnwind[SeenCount++] = Cur->UnwindInfoAddress;

        UNWIND_INFO_HEADER* UnwindInfo = nullptr;
        uint8_t Flags = 0;
        uint32_t AlignedCodes = 0;
        if (!ValidateUnwindInfoHeader(HostBase, ModSize, Cur->UnwindInfoAddress,
                &UnwindInfo, nullptr, &Flags, &AlignedCodes)) {
            return false;
        }
        const bool FilterProlog = (ChainSteps == 0 && ControlPcRva != 0xFFFFFFFFu && ControlPcRva >= Cur->BeginAddress);
        const uint32_t OffInChunk = FilterProlog ? (ControlPcRva - Cur->BeginAddress) : 0xFFFFFFFFu;
        bool MachDone = false;
        uint64_t MachRip = 0, MachRsp = 0;
        ApplySingleUnwindInfoCodes(Uc, UnwindInfo, OffInChunk, FilterProlog, InOutRsp, Gprs,
            &MachDone, &MachRip, &MachRsp);
        if (MachDone) {
            if (OutMachFrameTerminated) *OutMachFrameTerminated = true;
            if (OutMachRip) *OutMachRip = MachRip;
            if (OutMachRsp) *OutMachRsp = MachRsp;
            return true;
        }
        if (Flags & UNW_FLAG_CHAININFO) {
            Cur = (RUNTIME_FUNCTION_ENTRY*)((uint8_t*)(UnwindInfo + 1) + AlignedCodes * sizeof(UNWIND_CODE));
        } else {
            break;
        }
    }
    return true;
}

bool UnwindFrameWithRegs(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    uint64_t FrameRsp, uint64_t Gprs[16], uint64_t* OutReturnAddr, uint64_t* OutCallerRsp,
    uint32_t ControlPcRva) {
    uint64_t CurRsp = FrameRsp;
    UNWIND_INFO_HEADER* Info = nullptr;
    if (RtFunc && ControlPcRva != 0xFFFFFFFFu &&
        ValidateUnwindInfoHeader(HostBase, ModSize, RtFunc->UnwindInfoAddress, &Info, nullptr, nullptr, nullptr)) {
        if ((Info->VersionFlags & 0x07u) == 2u) {
            if (TryUnwindEpilogV2(Uc, HostBase, ModSize, RtFunc, Info, ControlPcRva,
                    CurRsp, Gprs, OutReturnAddr, OutCallerRsp)) {
                return true;
            }
        }
    }

    bool MachDone = false;
    uint64_t MachRip = 0, MachRsp = 0;
    if (!UnwindOneInfoChunk(Uc, HostBase, ModSize, RtFunc, ControlPcRva, CurRsp, Gprs,
            &MachDone, &MachRip, &MachRsp)) {
        return false;
    }
    if (MachDone) {
        *OutReturnAddr = MachRip;
        *OutCallerRsp = MachRsp;
        Gprs[4] = MachRsp;
        return true;
    }
    uint64_t RetAddr = 0;
    if (uc_mem_read(Uc, CurRsp, &RetAddr, 8) != UC_ERR_OK) {
        Logger::Log("{RED}SEH walk: failed to read return address at 0x%llx{RESET}\n", CurRsp);
        return false;
    }
    *OutReturnAddr = RetAddr;
    *OutCallerRsp = CurRsp + 8;
    Gprs[4] = *OutCallerRsp;
    return true;
}

bool BuildExceptionContext(uc_engine* Uc, uint32_t ExceptionCode, uint64_t FaultRip,
                                   uint64_t FaultAddress, uint64_t AccessType,
                                   uint64_t& OutExPtrsAddr, uint64_t& OutNewRsp) {
    uint64_t OrigRsp = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &OrigRsp);

    uint64_t ContextAddr = (OrigRsp - sizeof(CONTEXT)) & ~0xFULL;
    uint64_t ExRecAddr = ContextAddr - 0xA0;
    uint64_t ExPtrsAddr = ExRecAddr - 0x10;

    CONTEXT Ctx;
    memset(&Ctx, 0, sizeof(Ctx));
    Ctx.ContextFlags = 0x10001F;

    uc_reg_read(Uc, UC_X86_REG_RAX, &Ctx.Rax);
    uc_reg_read(Uc, UC_X86_REG_RCX, &Ctx.Rcx);
    uc_reg_read(Uc, UC_X86_REG_RDX, &Ctx.Rdx);
    uc_reg_read(Uc, UC_X86_REG_RBX, &Ctx.Rbx);
    uc_reg_read(Uc, UC_X86_REG_RSP, &Ctx.Rsp);
    uc_reg_read(Uc, UC_X86_REG_RBP, &Ctx.Rbp);
    uc_reg_read(Uc, UC_X86_REG_RSI, &Ctx.Rsi);
    uc_reg_read(Uc, UC_X86_REG_RDI, &Ctx.Rdi);
    uc_reg_read(Uc, UC_X86_REG_R8, &Ctx.R8);
    uc_reg_read(Uc, UC_X86_REG_R9, &Ctx.R9);
    uc_reg_read(Uc, UC_X86_REG_R10, &Ctx.R10);
    uc_reg_read(Uc, UC_X86_REG_R11, &Ctx.R11);
    uc_reg_read(Uc, UC_X86_REG_R12, &Ctx.R12);
    uc_reg_read(Uc, UC_X86_REG_R13, &Ctx.R13);
    uc_reg_read(Uc, UC_X86_REG_R14, &Ctx.R14);
    uc_reg_read(Uc, UC_X86_REG_R15, &Ctx.R15);

    uint64_t Rflags = 0;
    uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
    if (ExceptionCode == STATUS_SINGLE_STEP_EX) {
        Rflags &= ~0x100ULL;
    }
    Ctx.EFlags = (DWORD)Rflags;

    Ctx.Rip = FaultRip;

    uc_reg_read(Uc, kUcDrIds[0], &Ctx.Dr0);
    uc_reg_read(Uc, kUcDrIds[1], &Ctx.Dr1);
    uc_reg_read(Uc, kUcDrIds[2], &Ctx.Dr2);
    uc_reg_read(Uc, kUcDrIds[3], &Ctx.Dr3);
    uc_reg_read(Uc, kUcDrIds[4], &Ctx.Dr6);
    uc_reg_read(Uc, kUcDrIds[5], &Ctx.Dr7);

    uint32_t MxCsr = 0;
    uc_reg_read(Uc, UC_X86_REG_MXCSR, &MxCsr);
    Ctx.MxCsr = MxCsr;
    M128A* XmmOut = &Ctx.Xmm0;
    for (int X = 0; X < 16; ++X) {
        uc_reg_read(Uc, kUcXmmIds[X], &XmmOut[X]);
    }

    uint16_t SegVal = 0;
    uc_reg_read(Uc, UC_X86_REG_CS, &SegVal); Ctx.SegCs = SegVal;
    uc_reg_read(Uc, UC_X86_REG_DS, &SegVal); Ctx.SegDs = SegVal;
    uc_reg_read(Uc, UC_X86_REG_ES, &SegVal); Ctx.SegEs = SegVal;
    uc_reg_read(Uc, UC_X86_REG_FS, &SegVal); Ctx.SegFs = SegVal;
    uc_reg_read(Uc, UC_X86_REG_GS, &SegVal); Ctx.SegGs = SegVal;
    uc_reg_read(Uc, UC_X86_REG_SS, &SegVal); Ctx.SegSs = SegVal;

    uc_mem_write(Uc, ContextAddr, &Ctx, sizeof(CONTEXT));

    uint8_t ExRecBuf[0xA0];
    memset(ExRecBuf, 0, sizeof(ExRecBuf));
    WriteLe<uint32_t>(ExRecBuf + 0x00, static_cast<uint32_t>(ExceptionCode));
    WriteLe<uint32_t>(ExRecBuf + 0x04, static_cast<uint32_t>(0));
    WriteLe<uint64_t>(ExRecBuf + 0x08, static_cast<uint64_t>(0));
    WriteLe<uint64_t>(ExRecBuf + 0x10, static_cast<uint64_t>(FaultRip));

    if (ExceptionCode == STATUS_ACCESS_VIOLATION_EX) {
        bool IsNonCanonical = (FaultAddress >= 0x0000800000000000ULL && FaultAddress < 0xFFFF800000000000ULL);
        WriteLe<uint32_t>(ExRecBuf + 0x18, static_cast<uint32_t>(2));
        WriteLe<uint64_t>(ExRecBuf + 0x20, static_cast<uint64_t>(AccessType));
        WriteLe<uint64_t>(ExRecBuf + 0x28, static_cast<uint64_t>(IsNonCanonical ? 0xFFFFFFFFFFFFFFFFULL : FaultAddress));
    }

    uc_mem_write(Uc, ExRecAddr, ExRecBuf, 0xA0);

    uint64_t ExPtrsBuf[2];
    ExPtrsBuf[0] = ExRecAddr;
    ExPtrsBuf[1] = ContextAddr;
    uc_mem_write(Uc, ExPtrsAddr, ExPtrsBuf, 0x10);

    OutExPtrsAddr = ExPtrsAddr;
    OutNewRsp = (ExPtrsAddr - 0x28) & ~0xFULL;

    return true;
}

void RestoreNonVolatileRegs(uc_engine* Uc, uint64_t ContextUcAddr) {
    if (!ContextUcAddr) return;
    CONTEXT RestoredCtx;
    if (uc_mem_read(Uc, ContextUcAddr, &RestoredCtx, sizeof(CONTEXT)) != UC_ERR_OK) return;
    uc_reg_write(Uc, UC_X86_REG_RBX, &RestoredCtx.Rbx);
    uc_reg_write(Uc, UC_X86_REG_RBP, &RestoredCtx.Rbp);
    uc_reg_write(Uc, UC_X86_REG_RSI, &RestoredCtx.Rsi);
    uc_reg_write(Uc, UC_X86_REG_RDI, &RestoredCtx.Rdi);
    uc_reg_write(Uc, UC_X86_REG_R12, &RestoredCtx.R12);
    uc_reg_write(Uc, UC_X86_REG_R13, &RestoredCtx.R13);
    uc_reg_write(Uc, UC_X86_REG_R14, &RestoredCtx.R14);
    uc_reg_write(Uc, UC_X86_REG_R15, &RestoredCtx.R15);
}

bool FindScopeWithFilter(uint8_t* HostImageBase, uint64_t UcImageBase, uint64_t ModSize, uint32_t ScopeTableRva,
                                 uint32_t FaultRva, uint32_t StartIndex,
                                 uint64_t& OutJumpTarget, uint32_t& OutFilterRva, uint32_t& OutMatchedIndex) {
    if (!HostImageBase || ScopeTableRva == 0 || (uint64_t)ScopeTableRva + 4ULL > ModSize) return false;
    auto ScopeCount = ReadLe<uint32_t>(HostImageBase + ScopeTableRva);
    if (ScopeCount == 0 || ScopeCount > kMaxSehScopeCount) return false;
    if ((uint64_t)ScopeTableRva + 4ULL + (uint64_t)ScopeCount * sizeof(SCOPE_TABLE_ENTRY) > ModSize) return false;
    auto Entries = (SCOPE_TABLE_ENTRY*)(HostImageBase + ScopeTableRva + 4);

    for (uint32_t I = StartIndex; I < ScopeCount; I++) {
        if (Entries[I].BeginAddress >= Entries[I].EndAddress || Entries[I].EndAddress > ModSize)
            continue;
        if (FaultRva >= Entries[I].BeginAddress && FaultRva < Entries[I].EndAddress) {
            if (Entries[I].JumpTarget != 0) {
                if (Entries[I].JumpTarget >= ModSize)
                    continue;
                if (Entries[I].HandlerAddress != SEH_EXCEPTION_EXECUTE_HANDLER &&
                    Entries[I].HandlerAddress >= ModSize)
                    continue;
                OutJumpTarget = UcImageBase + Entries[I].JumpTarget;
                if (Entries[I].HandlerAddress == SEH_EXCEPTION_EXECUTE_HANDLER) {
                    OutFilterRva = 0;
                } else {
                    OutFilterRva = Entries[I].HandlerAddress;
                }
                OutMatchedIndex = I;
                return true;
            }
        }
    }

    return false;
}

void CollectFinallyHandlersInScope(
    uint8_t* HostImageBase, uint64_t UcImageBase, uint64_t ModSize, uint32_t ScopeTableRva,
    uint32_t CheckRva, uint32_t MaxScopeIndex, uint32_t TargetJumpRva,
    uint64_t EstablishedFrame, std::vector<std::pair<uint64_t, uint64_t>>& OutFunclets)
{
    if (!HostImageBase || ScopeTableRva == 0 || (uint64_t)ScopeTableRva + 4ULL > ModSize)
        return;
    uint32_t ScopeCount = ReadLe<uint32_t>(HostImageBase + ScopeTableRva);
    if (ScopeCount == 0 || ScopeCount > kMaxSehScopeCount)
        return;
    if ((uint64_t)ScopeTableRva + 4ULL + (uint64_t)ScopeCount * sizeof(SCOPE_TABLE_ENTRY) > ModSize)
        return;
    auto* Entries = (SCOPE_TABLE_ENTRY*)(HostImageBase + ScopeTableRva + 4);
    uint32_t Limit = (MaxScopeIndex < ScopeCount) ? MaxScopeIndex : ScopeCount;
    for (uint32_t I = 0; I < Limit; ++I) {
        if (Entries[I].BeginAddress >= Entries[I].EndAddress || Entries[I].EndAddress > ModSize)
            continue;
        if (CheckRva >= Entries[I].BeginAddress && CheckRva < Entries[I].EndAddress &&
            Entries[I].JumpTarget == 0 && Entries[I].HandlerAddress != 0 &&
            Entries[I].HandlerAddress < ModSize) {
            if (TargetJumpRva == 0xFFFFFFFFu ||
                TargetJumpRva < Entries[I].BeginAddress ||
                TargetJumpRva >= Entries[I].EndAddress) {
                OutFunclets.emplace_back(UcImageBase + Entries[I].HandlerAddress, EstablishedFrame);
            }
        }
    }
}

RUNTIME_FUNCTION_ENTRY* ResolveChainedFunction(
    uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    UNWIND_INFO_HEADER** OutUnwindInfo, uint8_t* OutFlags) {

    if (!HostBase || !RtFunc) return nullptr;
    UNWIND_INFO_HEADER* UnwindInfo = nullptr;
    uint8_t Flags = 0;
    uint32_t AlignedCodes = 0;
    if (!ValidateUnwindInfoHeader(HostBase, ModSize, RtFunc->UnwindInfoAddress,
            &UnwindInfo, nullptr, &Flags, &AlignedCodes)) {
        return nullptr;
    }

    uint32_t SeenUnwind[16] = { RtFunc->UnwindInfoAddress };
    int SeenCount = 1;
    for (int Step = 0; Step < 8 && (Flags & UNW_FLAG_CHAININFO); ++Step) {
        auto ChainedFunc = (RUNTIME_FUNCTION_ENTRY*)(
            (uint8_t*)(UnwindInfo + 1) + AlignedCodes * sizeof(UNWIND_CODE));
        bool Cycle = false;
        for (int S = 0; S < SeenCount; ++S) {
            if (SeenUnwind[S] == ChainedFunc->UnwindInfoAddress) { Cycle = true; break; }
        }
        if (Cycle) break;
        if (!ValidateUnwindInfoHeader(HostBase, ModSize, ChainedFunc->UnwindInfoAddress,
                &UnwindInfo, nullptr, &Flags, &AlignedCodes)) {
            break;
        }
        SeenUnwind[SeenCount++] = ChainedFunc->UnwindInfoAddress;
        RtFunc = ChainedFunc;
    }

    if (OutUnwindInfo) *OutUnwindInfo = UnwindInfo;
    if (OutFlags) *OutFlags = Flags;
    return RtFunc;
}

} // namespace SehDetail

RUNTIME_FUNCTION_ENTRY* SehDispatch::FindRuntimeFunction(uint8_t* HostImageBase, uint64_t ImageSize, uint32_t FaultRva) {
    uint32_t PdataRva = 0, PdataSize = 0;
    if (!SehDetail::GetExceptionDirectory(HostImageBase, ImageSize, PdataRva, PdataSize)) return nullptr;

    auto Entries = (RUNTIME_FUNCTION_ENTRY*)(HostImageBase + PdataRva);
    uint32_t Count = PdataSize / sizeof(RUNTIME_FUNCTION_ENTRY);

    if (Count == 0) return nullptr;

    uint32_t Lo = 0, Hi = Count - 1;
    while (Lo <= Hi) {
        uint32_t Mid = Lo + (Hi - Lo) / 2;
        if (FaultRva < Entries[Mid].BeginAddress) {
            if (Mid == 0) break;
            Hi = Mid - 1;
        } else if (FaultRva >= Entries[Mid].EndAddress) {
            Lo = Mid + 1;
        } else {
            if (Entries[Mid].BeginAddress >= Entries[Mid].EndAddress ||
                Entries[Mid].EndAddress > ImageSize ||
                Entries[Mid].UnwindInfoAddress >= ImageSize) {
                return nullptr;
            }
            return &Entries[Mid];
        }
    }

    return nullptr;
}

uint64_t SehDispatch::CalculateEstablishedFrame(uc_engine* Uc, uint8_t* HostImageBase, UNWIND_INFO_HEADER* UnwindInfo, UNWIND_CODE* Codes) {
    uint64_t Rsp = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
    return SehDetail::CalculateEstablishedFrameAt(Uc, Rsp, true, UnwindInfo, Codes);
}

bool SehDispatch::ProcessScopeTable(uint8_t* HostImageBase, uint64_t UcImageBase, uint64_t ModSize, uint32_t ScopeTableRva, uint32_t FaultRva, uint64_t& OutJumpTarget) {
    if (!HostImageBase || ScopeTableRva == 0 || (uint64_t)ScopeTableRva + 4ULL > ModSize)
        return false;
    auto ScopeCount = ReadLe<uint32_t>(HostImageBase + ScopeTableRva);
    Logger::Log("{MAG}  SEH ScopeTable: %u entries{RESET}\n", ScopeCount);

    if (ScopeCount > kMaxSehScopeCount || (uint64_t)ScopeTableRva + 4ULL + (uint64_t)ScopeCount * sizeof(SCOPE_TABLE_ENTRY) > ModSize) {
        Logger::Log("{RED}  SEH: scope count too large (%u), likely corrupt{RESET}\n", ScopeCount);
        return false;
    }

    auto Entries = (SCOPE_TABLE_ENTRY*)(HostImageBase + ScopeTableRva + 4);
    for (uint32_t I = 0; I < ScopeCount; I++) {
        if (ScopeCount <= 32) {
            Logger::Log("{GRY}    Scope[%u]: Begin=0x%x End=0x%x Handler=0x%x Jump=0x%x{RESET}\n",
                I, Entries[I].BeginAddress, Entries[I].EndAddress,
                Entries[I].HandlerAddress, Entries[I].JumpTarget);
        }

        if (Entries[I].BeginAddress >= Entries[I].EndAddress || Entries[I].EndAddress > ModSize)
            continue;

        if (FaultRva >= Entries[I].BeginAddress && FaultRva < Entries[I].EndAddress) {
            if (Entries[I].JumpTarget != 0 && Entries[I].JumpTarget < ModSize) {
                if (Entries[I].HandlerAddress == SEH_EXCEPTION_EXECUTE_HANDLER) {
                    Logger::Log("{GRN}  SEH: EXCEPTION_EXECUTE_HANDLER -> jumping to 0x%llx{RESET}\n",
                        UcImageBase + Entries[I].JumpTarget);
                    OutJumpTarget = UcImageBase + Entries[I].JumpTarget;
                    return true;
                }

                if (Entries[I].HandlerAddress < ModSize) {
                    Logger::Log("{CYN}  SEH: filter at 0x%x, assuming EXCEPTION_EXECUTE_HANDLER{RESET}\n",
                        Entries[I].HandlerAddress);
                    OutJumpTarget = UcImageBase + Entries[I].JumpTarget;
                    return true;
                }
            }

            if (Entries[I].HandlerAddress != 0 && Entries[I].HandlerAddress < ModSize && Entries[I].JumpTarget == 0) {
                Logger::Log("{CYN}  SEH: __finally block at 0x%x{RESET}\n", Entries[I].HandlerAddress);
            }
        }
    }

    return false;
}
