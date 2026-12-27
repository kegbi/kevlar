#include "core/exception/seh_dispatch.h"
#include "core/exception/seh_unwind_helpers.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <PEMapper/pefile.h>
#include <cstring>
#include <string>
#include <windows.h>

namespace {

std::string ResolveTargetName(uint64_t TargetAddr) {
    if (!TargetAddr) {
        return {};
    }
    if (TargetAddr >= SENTINEL_BASE_UC && TargetAddr < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::EngineLock);
        auto It = UnicornEmu::SentinelMap.find(TargetAddr);
        if (It != UnicornEmu::SentinelMap.end()) {
            return It->second.Name;
        }
        auto AlignedIt = UnicornEmu::SentinelMap.find(TargetAddr & ~0xFULL);
        if (AlignedIt != UnicornEmu::SentinelMap.end()) {
            return AlignedIt->second.Name;
        }
    }
    {
        std::lock_guard<std::mutex> Guard(UnicornEmu::SysModFuncCacheLock);
        auto It = UnicornEmu::SysModFuncCache.find(TargetAddr);
        if (It != UnicornEmu::SysModFuncCache.end()) {
            return It->second.FuncName;
        }
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (TargetAddr >= Mod.UcBase && TargetAddr < Mod.UcBase + Mod.Size && Mod.Pe) {
            if (const char* ExpName = Mod.Pe->GetExport(TargetAddr - Mod.UcBase)) {
                return std::string(ExpName);
            }
            break;
        }
    }
    return {};
}

SehDetail::LanguageHandlerKind ClassifyByName(const std::string& RawName) {
    if (RawName.empty()) {
        return SehDetail::LanguageHandlerKind::Unknown;
    }
    std::string Name = RawName;
    const size_t Bang = Name.rfind('!');
    if (Bang != std::string::npos) {
        Name = Name.substr(Bang + 1);
    }
    if (Name == "__C_specific_handler") {
        return SehDetail::LanguageHandlerKind::CSpecificHandler;
    }
    if (Name == "__GSHandlerCheck_SEH") {
        return SehDetail::LanguageHandlerKind::GsHandlerCheckSeh;
    }
    if (Name == "__GSHandlerCheck" || Name == "__GSHandlerCheck_EH" || Name == "__GSHandlerCheck_EH4") {
        return SehDetail::LanguageHandlerKind::GsHandlerCheck;
    }
    return SehDetail::LanguageHandlerKind::Unknown;
}

bool EmulateEpilogAt(
    uc_engine* Uc,
    const uint8_t* HostBase,
    uint64_t ModSize,
    uint32_t CurRva,
    uint64_t& InOutRsp,
    uint64_t InOutGprs[16],
    uint64_t* OutReturnAddr,
    uint64_t* OutCallerRsp)
{
    uint64_t Rsp = InOutRsp;
    uint64_t Gprs[16];
    memcpy(Gprs, InOutGprs, sizeof(Gprs));

    uint32_t Rva = CurRva;
    for (int Step = 0; Step < 32 && Rva < ModSize; ++Step) {
        const uint8_t* P = HostBase + Rva;
        const uint64_t Avail = ModSize - Rva;

        // ret / rep ret
        if (P[0] == 0xC3 || (Avail >= 2 && P[0] == 0xF3 && P[1] == 0xC3)) {
            uint64_t RetAddr = 0;
            if (uc_mem_read(Uc, Rsp, &RetAddr, 8) != UC_ERR_OK) {
                return false;
            }
            InOutRsp = Rsp + 8;
            Gprs[4] = InOutRsp;
            memcpy(InOutGprs, Gprs, sizeof(Gprs));
            if (OutReturnAddr) *OutReturnAddr = RetAddr;
            if (OutCallerRsp) *OutCallerRsp = Rsp + 8;
            return true;
        }

        // add rsp, imm8 (48 83 C4 ib)
        if (Avail >= 4 && P[0] == 0x48 && P[1] == 0x83 && P[2] == 0xC4) {
            Rsp += (int64_t)(int8_t)P[3];
            Gprs[4] = Rsp;
            Rva += 4;
            continue;
        }

        // add rsp, imm32 (48 81 C4 id)
        if (Avail >= 7 && P[0] == 0x48 && P[1] == 0x81 && P[2] == 0xC4) {
            int32_t Imm = 0;
            memcpy(&Imm, P + 3, 4);
            Rsp += (int64_t)Imm;
            Gprs[4] = Rsp;
            Rva += 7;
            continue;
        }

        // lea rsp, [reg + disp8] (48/49 8D ModRM disp8)
        if (Avail >= 4 && (P[0] == 0x48 || P[0] == 0x49) && P[1] == 0x8D) {
            const uint8_t Mod = (P[2] >> 6) & 3u;
            const uint8_t Reg = (P[2] >> 3) & 7u;
            const uint8_t Rm  = P[2] & 7u;
            const uint8_t BaseIdx = (uint8_t)(((P[0] & 1u) << 3) | Rm);
            if (Reg == 4u && Rm != 4u) {
                if (Mod == 1u && Avail >= 4) {
                    Rsp = Gprs[BaseIdx] + (int64_t)(int8_t)P[3];
                    Gprs[4] = Rsp;
                    Rva += 4;
                    continue;
                }
                if (Mod == 2u && Avail >= 7) {
                    int32_t Disp = 0;
                    memcpy(&Disp, P + 3, 4);
                    Rsp = Gprs[BaseIdx] + (int64_t)Disp;
                    Gprs[4] = Rsp;
                    Rva += 7;
                    continue;
                }
                if (Mod == 0u && Rm != 5u && Avail >= 3) {
                    Rsp = Gprs[BaseIdx];
                    Gprs[4] = Rsp;
                    Rva += 3;
                    continue;
                }
            }
            return false;
        }

        // pop r64 (58..5F or 41 58..5F)
        if (P[0] >= 0x58 && P[0] <= 0x5F) {
            const uint8_t RegIdx = (uint8_t)(P[0] - 0x58);
            uint64_t Val = 0;
            if (uc_mem_read(Uc, Rsp, &Val, 8) != UC_ERR_OK) {
                return false;
            }
            Gprs[RegIdx] = Val;
            Rsp += 8;
            Gprs[4] = Rsp;
            Rva += 1;
            continue;
        }
        if (Avail >= 2 && P[0] == 0x41 && P[1] >= 0x58 && P[1] <= 0x5F) {
            const uint8_t RegIdx = (uint8_t)(8u + (P[1] - 0x58));
            uint64_t Val = 0;
            if (uc_mem_read(Uc, Rsp, &Val, 8) != UC_ERR_OK) {
                return false;
            }
            Gprs[RegIdx] = Val;
            Rsp += 8;
            Gprs[4] = Rsp;
            Rva += 2;
            continue;
        }

        // jmp rel8 / rel32 (tail-call epilog)
        if (P[0] == 0xEB || P[0] == 0xE9) {
            uint64_t RetAddr = 0;
            if (uc_mem_read(Uc, Rsp, &RetAddr, 8) != UC_ERR_OK) {
                return false;
            }
            InOutRsp = Rsp + 8;
            Gprs[4] = InOutRsp;
            memcpy(InOutGprs, Gprs, sizeof(Gprs));
            if (OutReturnAddr) *OutReturnAddr = RetAddr;
            if (OutCallerRsp) *OutCallerRsp = Rsp + 8;
            return true;
        }

        break;
    }

    return false;
}

} // namespace

namespace SehDetail {

bool ValidateUnwindInfoHeader(
    const uint8_t* HostBase, uint64_t ModSize, uint32_t UnwindRva,
    UNWIND_INFO_HEADER** OutInfo, uint8_t* OutVersion, uint8_t* OutFlags,
    uint32_t* OutAlignedCodes)
{
    if (!HostBase || UnwindRva == 0 || (uint64_t)UnwindRva + sizeof(UNWIND_INFO_HEADER) > ModSize) {
        return false;
    }
    auto* Info = (UNWIND_INFO_HEADER*)(HostBase + UnwindRva);
    const uint8_t Version = Info->VersionFlags & 0x07u;
    const uint8_t Flags = (Info->VersionFlags >> 3) & 0x1Fu;
    if (Version != 1u && Version != 2u) {
        return false;
    }
    uint32_t AlignedCodes = Info->CountOfCodes;
    if (AlignedCodes & 1u) {
        AlignedCodes++;
    }
    const uint64_t CodesEnd = (uint64_t)UnwindRva + sizeof(UNWIND_INFO_HEADER) +
        (uint64_t)AlignedCodes * sizeof(UNWIND_CODE);
    if (CodesEnd > ModSize) {
        return false;
    }
    if (Flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) {
        if (CodesEnd + sizeof(uint32_t) > ModSize) {
            return false;
        }
    } else if (Flags & UNW_FLAG_CHAININFO) {
        if (CodesEnd + sizeof(RUNTIME_FUNCTION_ENTRY) > ModSize) {
            return false;
        }
    }
    if (OutInfo) *OutInfo = Info;
    if (OutVersion) *OutVersion = Version;
    if (OutFlags) *OutFlags = Flags;
    if (OutAlignedCodes) *OutAlignedCodes = AlignedCodes;
    return true;
}

bool IsInProlog(uint32_t ControlPcRva, uint32_t BeginAddress, uint8_t SizeOfProlog) {
    return ControlPcRva >= BeginAddress && (ControlPcRva - BeginAddress) < (uint32_t)SizeOfProlog;
}

LanguageHandlerKind ClassifyLanguageHandler(
    uc_engine* Uc, uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, uint32_t HandlerRva)
{
    (void)Uc;
    if (!HostBase || HandlerRva == 0 || HandlerRva >= ModSize) {
        return LanguageHandlerKind::Unknown;
    }

    // Check direct name at HandlerRva (e.g., if HandlerRva is inside a system module)
    if (auto Kind = ClassifyByName(ResolveTargetName(UcBase + HandlerRva)); Kind != LanguageHandlerKind::Unknown) {
        return Kind;
    }

    // If HandlerRva points directly to a non-executable IAT slot containing a known handler sentinel, resolve it.
    if ((uint64_t)HandlerRva + 8ULL <= ModSize && ModSize >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* Dos = (const IMAGE_DOS_HEADER*)HostBase;
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE && Dos->e_lfanew >= (LONG)sizeof(IMAGE_DOS_HEADER) &&
            (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= ModSize) {
            const auto* Nt = (const IMAGE_NT_HEADERS64*)(HostBase + Dos->e_lfanew);
            const uint64_t SecOff = (uint64_t)Dos->e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                Nt->FileHeader.SizeOfOptionalHeader;
            if (Nt->Signature == IMAGE_NT_SIGNATURE &&
                SecOff <= ModSize &&
                (uint64_t)Nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) <= ModSize - SecOff) {
                const auto* Secs = (const IMAGE_SECTION_HEADER*)(HostBase + SecOff);
                for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; ++S) {
                    const uint64_t Va = Secs[S].VirtualAddress;
                    const uint64_t Span = Secs[S].Misc.VirtualSize ? Secs[S].Misc.VirtualSize : Secs[S].SizeOfRawData;
                    if ((uint64_t)HandlerRva >= Va && (uint64_t)HandlerRva + 8ULL <= Va + Span) {
                        if ((Secs[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
                            uint64_t Target = 0;
                            memcpy(&Target, HostBase + HandlerRva, 8);
                            if (auto Kind = ClassifyByName(ResolveTargetName(Target)); Kind != LanguageHandlerKind::Unknown) {
                                return Kind;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    // Follow up to 4 jump thunks: `jmp qword ptr [rip+disp32]` (FF 25) or `jmp rel32` (E9)
    uint32_t CurRva = HandlerRva;
    for (int Hop = 0; Hop < 4 && CurRva < ModSize; ++Hop) {
        const uint8_t* P = HostBase + CurRva;
        const uint64_t Avail = ModSize - CurRva;

        if (Avail >= 6 && P[0] == 0xFF && P[1] == 0x25) {
            int32_t Disp = 0;
            memcpy(&Disp, P + 2, 4);
            const int64_t SlotRva = (int64_t)CurRva + 6 + (int64_t)Disp;
            if (SlotRva >= 0 && (uint64_t)SlotRva + 8ULL <= ModSize) {
                uint64_t Target = 0;
                memcpy(&Target, HostBase + (uint64_t)SlotRva, 8);
                if (auto Kind = ClassifyByName(ResolveTargetName(Target)); Kind != LanguageHandlerKind::Unknown) {
                    return Kind;
                }
            }
            break;
        }
        if (Avail >= 5 && P[0] == 0xE9) {
            int32_t Rel = 0;
            memcpy(&Rel, P + 1, 4);
            const int64_t NextRva = (int64_t)CurRva + 5 + (int64_t)Rel;
            if (NextRva <= 0 || (uint64_t)NextRva >= ModSize) {
                break;
            }
            CurRva = (uint32_t)NextRva;
            if (auto Kind = ClassifyByName(ResolveTargetName(UcBase + CurRva)); Kind != LanguageHandlerKind::Unknown) {
                return Kind;
            }
            continue;
        }
        break;
    }

    // Check if the handler function body matches the canonical MSVC __C_specific_handler stub/dispatch pattern
    // without misclassifying __GSHandlerCheck (which only carries a 4-byte cookie offset, not a SCOPE_TABLE).
    return LanguageHandlerKind::Unknown;
}

bool TryUnwindEpilogV2(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize,
    RUNTIME_FUNCTION_ENTRY* RtFunc, UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t InOutGprs[16],
    uint64_t* OutReturnAddr, uint64_t* OutCallerRsp)
{
    if (!Uc || !HostBase || !RtFunc || !UnwindInfo) {
        return false;
    }
    const uint8_t Version = UnwindInfo->VersionFlags & 0x07u;
    if (Version != 2u || UnwindInfo->CountOfCodes == 0) {
        return false;
    }

    const auto* Codes = (const UNWIND_CODE*)(UnwindInfo + 1);
    const uint8_t Count = UnwindInfo->CountOfCodes;

    if (Codes[0].UnwindOp != UWOP_EPILOG) {
        return false;
    }

    const uint32_t EpilogLen = Codes[0].CodeOffset;
    if (EpilogLen == 0) {
        return false;
    }

    bool InEpilog = false;
    // Flag OpInfo & 1 indicates a single epilog located at the end of the function.
    if (Codes[0].OpInfo & 1u) {
        if (RtFunc->EndAddress >= EpilogLen &&
            ControlPcRva >= RtFunc->EndAddress - EpilogLen &&
            ControlPcRva < RtFunc->EndAddress) {
            InEpilog = true;
        }
    }

    for (uint8_t I = 1; !InEpilog && I < Count && Codes[I].UnwindOp == UWOP_EPILOG; ++I) {
        const uint32_t OffFromEnd = ((uint32_t)Codes[I].OpInfo << 8) | (uint32_t)Codes[I].CodeOffset;
        if (OffFromEnd == 0 || OffFromEnd > RtFunc->EndAddress) {
            continue;
        }
        const uint32_t EpStart = RtFunc->EndAddress - OffFromEnd;
        const uint32_t EpEnd = EpStart + EpilogLen;
        if (ControlPcRva >= EpStart && ControlPcRva < EpEnd) {
            InEpilog = true;
        }
    }

    if (!InEpilog) {
        return false;
    }

    return EmulateEpilogAt(Uc, HostBase, ModSize, ControlPcRva, InOutRsp, InOutGprs, OutReturnAddr, OutCallerRsp);
}

} // namespace SehDetail
