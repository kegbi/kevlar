#include "core/exception/seh_dispatch.h"
#include "core/exception/seh_unwind_helpers.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <PEMapper/pefile.h>
#include <Zydis/Zydis.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <windows.h>

namespace {

struct HandlerCacheKey {
    uint64_t UcBase = 0;
    uint32_t HandlerRva = 0;
    uint32_t ScopeTableRva = 0;
    bool operator==(const HandlerCacheKey& O) const {
        return UcBase == O.UcBase && HandlerRva == O.HandlerRva && ScopeTableRva == O.ScopeTableRva;
    }
};
struct HandlerCacheKeyHash {
    size_t operator()(const HandlerCacheKey& K) const {
        size_t H = std::hash<uint64_t>{}(K.UcBase);
        H ^= std::hash<uint64_t>{}(((uint64_t)K.HandlerRva << 32) | K.ScopeTableRva) + 0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
        return H;
    }
};
std::mutex gHandlerClassifyMu;
std::unordered_map<HandlerCacheKey, SehDetail::LanguageHandlerKind, HandlerCacheKeyHash> gHandlerClassifyCache;

const ZydisDecoder* GetX64Decoder() {
    static std::once_flag Once;
    static ZydisDecoder Decoder{};
    std::call_once(Once, []() {
        ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    });
    return &Decoder;
}

int ZydisRegToGprIndex(ZydisRegister Reg) {
    switch (Reg) {
    case ZYDIS_REGISTER_RAX: return 0;
    case ZYDIS_REGISTER_RCX: return 1;
    case ZYDIS_REGISTER_RDX: return 2;
    case ZYDIS_REGISTER_RBX: return 3;
    case ZYDIS_REGISTER_RSP: return 4;
    case ZYDIS_REGISTER_RBP: return 5;
    case ZYDIS_REGISTER_RSI: return 6;
    case ZYDIS_REGISTER_RDI: return 7;
    case ZYDIS_REGISTER_R8:  return 8;
    case ZYDIS_REGISTER_R9:  return 9;
    case ZYDIS_REGISTER_R10: return 10;
    case ZYDIS_REGISTER_R11: return 11;
    case ZYDIS_REGISTER_R12: return 12;
    case ZYDIS_REGISTER_R13: return 13;
    case ZYDIS_REGISTER_R14: return 14;
    case ZYDIS_REGISTER_R15: return 15;
    default: return -1;
    }
}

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

bool ReadQwordPreferHost(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize,
    uint64_t AddrUc, uint64_t& OutVal)
{
    if (HostBase && AddrUc >= UcBase) {
        const uint64_t Off = AddrUc - UcBase;
        if (Off <= ModSize && ModSize - Off >= sizeof(uint64_t)) {
            memcpy(&OutVal, HostBase + Off, sizeof(uint64_t));
            return true;
        }
    }
    return Uc && UnicornMem::ReadGuestBytes(Uc, AddrUc, &OutVal, sizeof(uint64_t));
}

size_t ReadCodeBytesAt(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize,
    uint64_t AddrUc, uint8_t OutBuf[15])
{
    if (HostBase && AddrUc >= UcBase && AddrUc < UcBase + ModSize) {
        const uint64_t Off = AddrUc - UcBase;
        const size_t Avail = (size_t)std::min<uint64_t>(15ULL, ModSize - Off);
        memcpy(OutBuf, HostBase + Off, Avail);
        return Avail;
    }
    uint64_t ModUc = 0, ModSz = 0;
    uint8_t* ModHost = nullptr;
    if (SehDetail::FindModuleForAddress(AddrUc, ModUc, ModSz, &ModHost) && ModHost) {
        const uint64_t Off = AddrUc - ModUc;
        if (Off < ModSz) {
            const size_t Avail = (size_t)std::min<uint64_t>(15ULL, ModSz - Off);
            memcpy(OutBuf, ModHost + Off, Avail);
            return Avail;
        }
    }
    if (Uc) {
        for (size_t TryLen : { (size_t)15, (size_t)6, (size_t)5, (size_t)2 }) {
            if (UnicornMem::ReadGuestBytes(Uc, AddrUc, OutBuf, TryLen)) {
                return TryLen;
            }
        }
    }
    return 0;
}

SehDetail::LanguageHandlerKind ResolveTargetWithJmpThunks(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, uint64_t TargetUc)
{
    uint64_t CurUc = TargetUc;
    for (int Hop = 0; Hop <= 2 && CurUc != 0; ++Hop) {
        auto Kind = ClassifyByName(ResolveTargetName(CurUc));
        if (Kind != SehDetail::LanguageHandlerKind::Unknown) {
            return Kind;
        }
        if (Hop == 2) {
            break;
        }
        uint8_t Bytes[15] = {};
        const size_t Avail = ReadCodeBytesAt(Uc, HostBase, UcBase, ModSize, CurUc, Bytes);
        if (Avail == 0) {
            break;
        }
        ZydisDecodedInstruction Insn{};
        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(GetX64Decoder(), Bytes, Avail, &Insn, Ops)) ||
            Insn.mnemonic != ZYDIS_MNEMONIC_JMP || Insn.operand_count_visible < 1) {
            break;
        }
        uint64_t NextUc = 0;
        if (Ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            (Bytes[0] == 0xE9 || Bytes[0] == 0xEB)) {
            ZyanU64 Abs = 0;
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Insn, &Ops[0], CurUc, &Abs))) {
                break;
            }
            NextUc = Abs;
        } else if (Bytes[0] == 0xFF && Bytes[1] == 0x25 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            Ops[0].mem.base == ZYDIS_REGISTER_RIP &&
            Ops[0].mem.index == ZYDIS_REGISTER_NONE &&
            Ops[0].size == 64) {
            ZyanU64 SlotUc = 0;
            if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Insn, &Ops[0], CurUc, &SlotUc))) {
                break;
            }
            if (!ReadQwordPreferHost(Uc, HostBase, UcBase, ModSize, SlotUc, NextUc)) {
                break;
            }
        } else {
            break;
        }
        if (NextUc == 0 || NextUc == CurUc) {
            break;
        }
        CurUc = NextUc;
    }
    return SehDetail::LanguageHandlerKind::Unknown;
}

bool ScanHandlerBodyForCSpecificHandler(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, uint32_t ScanStartRva)
{
    if (!HostBase || ScanStartRva == 0 || ScanStartRva >= ModSize) {
        return false;
    }
    const RUNTIME_FUNCTION_ENTRY* HandlerRt =
        SehDispatch::FindRuntimeFunction(const_cast<uint8_t*>(HostBase), ModSize, ScanStartRva);
    const uint64_t CapEnd = std::min<uint64_t>(ModSize, (uint64_t)ScanStartRva + 256ULL);
    uint64_t ScanEndRva = CapEnd;
    if (HandlerRt && HandlerRt->EndAddress > ScanStartRva && HandlerRt->EndAddress <= ModSize) {
        ScanEndRva = std::min<uint64_t>(HandlerRt->EndAddress, CapEnd);
    }

    uint64_t Rva = ScanStartRva;
    const ZydisDecoder* Dec = GetX64Decoder();
    for (int Insns = 0; Insns < 64 && Rva < ScanEndRva; ++Insns) {
        ZydisDecodedInstruction Insn{};
        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT]{};
        const ZyanUSize Avail = (ZyanUSize)(ModSize - Rva);
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(Dec, HostBase + Rva, Avail, &Insn, Ops)) ||
            Insn.length == 0) {
            break;
        }
        if (Insn.mnemonic == ZYDIS_MNEMONIC_INT3 || Insn.mnemonic == ZYDIS_MNEMONIC_UD2) {
            break;
        }
        if (Insn.mnemonic == ZYDIS_MNEMONIC_RET && !HandlerRt) {
            break;
        }
        if ((Insn.mnemonic == ZYDIS_MNEMONIC_CALL || Insn.mnemonic == ZYDIS_MNEMONIC_JMP) &&
            Insn.operand_count_visible >= 1) {
            uint64_t TargetUc = 0;
            const uint64_t InsnUc = UcBase + Rva;
            if (Ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 Abs = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Insn, &Ops[0], InsnUc, &Abs))) {
                    TargetUc = Abs;
                }
            } else if (Ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                Ops[0].mem.base == ZYDIS_REGISTER_RIP &&
                Ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                Ops[0].size == 64) {
                ZyanU64 SlotUc = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Insn, &Ops[0], InsnUc, &SlotUc))) {
                    ReadQwordPreferHost(Uc, HostBase, UcBase, ModSize, SlotUc, TargetUc);
                }
            }
            if (TargetUc != 0 &&
                ResolveTargetWithJmpThunks(Uc, HostBase, UcBase, ModSize, TargetUc) ==
                    SehDetail::LanguageHandlerKind::CSpecificHandler) {
                return true;
            }
        }
        Rva += Insn.length;
    }
    return false;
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
    if (!Uc || !HostBase || CurRva >= ModSize) {
        return false;
    }
    uint64_t Rsp = InOutRsp;
    uint64_t Gprs[16];
    memcpy(Gprs, InOutGprs, sizeof(Gprs));

    const ZydisDecoder* Dec = GetX64Decoder();
    uint64_t Rva = CurRva;
    for (int Step = 0; Step < 64 && Rva < ModSize; ++Step) {
        ZydisDecodedInstruction Insn{};
        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT]{};
        const ZyanUSize Avail = (ZyanUSize)(ModSize - Rva);
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(Dec, HostBase + Rva, Avail, &Insn, Ops)) ||
            Insn.length == 0) {
            return false;
        }

        // ret (incl. rep ret) and all jmp forms (tail-call epilog)
        if (Insn.mnemonic == ZYDIS_MNEMONIC_RET || Insn.mnemonic == ZYDIS_MNEMONIC_JMP) {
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

        // nop (all lengths)
        if (Insn.mnemonic == ZYDIS_MNEMONIC_NOP) {
            Rva += Insn.length;
            continue;
        }

        // Memory-source XMM loads treated as GPR/RSP no-ops
        if ((Insn.mnemonic == ZYDIS_MNEMONIC_MOVAPS ||
             Insn.mnemonic == ZYDIS_MNEMONIC_MOVUPS ||
             Insn.mnemonic == ZYDIS_MNEMONIC_MOVDQA ||
             Insn.mnemonic == ZYDIS_MNEMONIC_MOVDQU ||
             Insn.mnemonic == ZYDIS_MNEMONIC_VMOVAPS ||
             Insn.mnemonic == ZYDIS_MNEMONIC_VMOVDQA) &&
            Insn.operand_count_visible >= 2 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].reg.value >= ZYDIS_REGISTER_XMM0 &&
            Ops[0].reg.value <= ZYDIS_REGISTER_XMM15 &&
            Ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            Rva += Insn.length;
            continue;
        }

        // add rsp, imm
        if (Insn.mnemonic == ZYDIS_MNEMONIC_ADD &&
            Insn.operand_count_visible >= 2 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].reg.value == ZYDIS_REGISTER_RSP &&
            Ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const int64_t Delta = Ops[1].imm.is_signed ? Ops[1].imm.value.s : (int64_t)Ops[1].imm.value.u;
            Rsp = (uint64_t)((int64_t)Rsp + Delta);
            Gprs[4] = Rsp;
            Rva += Insn.length;
            continue;
        }

        // lea rsp, [base + disp] (no index, base != RIP)
        if (Insn.mnemonic == ZYDIS_MNEMONIC_LEA &&
            Insn.operand_count_visible >= 2 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].reg.value == ZYDIS_REGISTER_RSP &&
            Ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            Ops[1].mem.index == ZYDIS_REGISTER_NONE &&
            Ops[1].mem.base != ZYDIS_REGISTER_NONE &&
            Ops[1].mem.base != ZYDIS_REGISTER_RIP) {
            const int BaseIdx = ZydisRegToGprIndex(Ops[1].mem.base);
            if (BaseIdx < 0) {
                return false;
            }
            const int64_t Disp = Ops[1].mem.disp.has_displacement ? Ops[1].mem.disp.value : 0;
            Rsp = (uint64_t)((int64_t)Gprs[BaseIdx] + Disp);
            Gprs[4] = Rsp;
            Rva += Insn.length;
            continue;
        }

        // mov rsp, r64
        if (Insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
            Insn.operand_count_visible >= 2 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].reg.value == ZYDIS_REGISTER_RSP &&
            Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[1].size == 64) {
            const int SrcIdx = ZydisRegToGprIndex(Ops[1].reg.value);
            if (SrcIdx < 0) {
                return false;
            }
            Rsp = Gprs[SrcIdx];
            Gprs[4] = Rsp;
            Rva += Insn.length;
            continue;
        }

        // mov r64, [base + disp] (base != RIP, index == NONE, 64-bit)
        if (Insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
            Insn.operand_count_visible >= 2 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].size == 64 &&
            Ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            Ops[1].size == 64 &&
            Ops[1].mem.index == ZYDIS_REGISTER_NONE &&
            Ops[1].mem.base != ZYDIS_REGISTER_NONE &&
            Ops[1].mem.base != ZYDIS_REGISTER_RIP) {
            const int DstIdx = ZydisRegToGprIndex(Ops[0].reg.value);
            const int BaseIdx = ZydisRegToGprIndex(Ops[1].mem.base);
            if (DstIdx < 0 || BaseIdx < 0) {
                return false;
            }
            const int64_t Disp = Ops[1].mem.disp.has_displacement ? Ops[1].mem.disp.value : 0;
            const uint64_t Addr = (uint64_t)((int64_t)Gprs[BaseIdx] + Disp);
            uint64_t Val = 0;
            if (uc_mem_read(Uc, Addr, &Val, 8) != UC_ERR_OK) {
                return false;
            }
            Gprs[DstIdx] = Val;
            if (DstIdx == 4) {
                Rsp = Val;
            }
            Rva += Insn.length;
            continue;
        }

        // pop r64 (pop rsp sets Rsp = Val without adding 8)
        if (Insn.mnemonic == ZYDIS_MNEMONIC_POP &&
            Insn.operand_count_visible >= 1 &&
            Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            Ops[0].size == 64) {
            const int RegIdx = ZydisRegToGprIndex(Ops[0].reg.value);
            if (RegIdx < 0) {
                return false;
            }
            uint64_t Val = 0;
            if (uc_mem_read(Uc, Rsp, &Val, 8) != UC_ERR_OK) {
                return false;
            }
            Gprs[RegIdx] = Val;
            if (RegIdx == 4) {
                Rsp = Val;
            } else {
                Rsp += 8;
            }
            Gprs[4] = Rsp;
            Rva += Insn.length;
            continue;
        }

        return false;
    }

    return false;
}

} // namespace

namespace SehDetail {

bool ValidateScopeTableData(
    const uint8_t* HostBase, uint64_t ModSize, uint32_t ScopeTableRva, bool RequireGsTrailer)
{
    if (!HostBase || ScopeTableRva == 0 || (uint64_t)ScopeTableRva + 4ULL > ModSize) {
        return false;
    }
    uint32_t Count = 0;
    memcpy(&Count, HostBase + ScopeTableRva, sizeof(Count));
    if (Count < 1u || Count > kMaxSehScopeCount) {
        return false;
    }
    const uint64_t TableHeaderEnd = (uint64_t)ScopeTableRva + 4ULL;
    if ((uint64_t)Count > (ModSize - TableHeaderEnd) / sizeof(SCOPE_TABLE_ENTRY)) {
        return false;
    }
    const uint64_t TableEnd = TableHeaderEnd + (uint64_t)Count * sizeof(SCOPE_TABLE_ENTRY);
    if (TableEnd > ModSize) {
        return false;
    }

    for (uint32_t I = 0; I < Count; ++I) {
        SCOPE_TABLE_ENTRY Entry{};
        memcpy(&Entry, HostBase + TableHeaderEnd + (uint64_t)I * sizeof(SCOPE_TABLE_ENTRY), sizeof(Entry));
        if (Entry.BeginAddress >= Entry.EndAddress || (uint64_t)Entry.EndAddress > ModSize) {
            return false;
        }
        if (Entry.JumpTarget != 0) {
            if ((uint64_t)Entry.JumpTarget >= ModSize) {
                return false;
            }
            if (!(Entry.HandlerAddress == SEH_EXCEPTION_EXECUTE_HANDLER ||
                  (Entry.HandlerAddress != 0 && (uint64_t)Entry.HandlerAddress < ModSize))) {
                return false;
            }
        } else {
            if (!(Entry.HandlerAddress != 0 && (uint64_t)Entry.HandlerAddress < ModSize)) {
                return false;
            }
        }
    }

    if (RequireGsTrailer) {
        if (TableEnd + 4ULL > ModSize) {
            return false;
        }
        uint32_t GsData = 0;
        memcpy(&GsData, HostBase + TableEnd, sizeof(GsData));
        if (GsData & 0x4u) {
            if (TableEnd + 12ULL > ModSize) {
                return false;
            }
            uint32_t Alignment = 0;
            memcpy(&Alignment, HostBase + TableEnd + 8ULL, sizeof(Alignment));
            if (Alignment < 8u || Alignment > 0x10000u || (Alignment & (Alignment - 1u)) != 0u) {
                return false;
            }
        }
    }
    return true;
}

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

void ClearHandlerClassifyCache() {
    std::lock_guard<std::mutex> G(gHandlerClassifyMu);
    gHandlerClassifyCache.clear();
}

LanguageHandlerKind ClassifyLanguageHandler(
    uc_engine* Uc, uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, uint32_t HandlerRva,
    uint32_t ScopeTableRva)
{
    if (!HostBase || HandlerRva == 0 || HandlerRva >= ModSize) {
        return LanguageHandlerKind::Unknown;
    }

    const HandlerCacheKey CacheKey{ UcBase, HandlerRva, ScopeTableRva };
    {
        std::lock_guard<std::mutex> G(gHandlerClassifyMu);
        auto CIt = gHandlerClassifyCache.find(CacheKey);
        if (CIt != gHandlerClassifyCache.end()) {
            return CIt->second;
        }
    }
    auto StoreAndReturn = [&](LanguageHandlerKind Kind) -> LanguageHandlerKind {
        std::lock_guard<std::mutex> G(gHandlerClassifyMu);
        gHandlerClassifyCache[CacheKey] = Kind;
        return Kind;
    };

    // Check direct name at HandlerRva (e.g., if HandlerRva is inside a system module)
    if (auto Kind = ClassifyByName(ResolveTargetName(UcBase + HandlerRva)); Kind != LanguageHandlerKind::Unknown) {
        return StoreAndReturn(Kind);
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
                                return StoreAndReturn(Kind);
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
                    return StoreAndReturn(Kind);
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
                return StoreAndReturn(Kind);
            }
            continue;
        }
        break;
    }

    const uint32_t ScanStartRva = CurRva;
    if (ScanHandlerBodyForCSpecificHandler(Uc, HostBase, UcBase, ModSize, ScanStartRva)) {
        if (ScopeTableRva == 0 || ValidateScopeTableData(HostBase, ModSize, ScopeTableRva, true)) {
            return StoreAndReturn(LanguageHandlerKind::GsHandlerCheckSeh);
        }
        return StoreAndReturn(LanguageHandlerKind::GsHandlerCheck);
    }

    return StoreAndReturn(LanguageHandlerKind::Unknown);
}

bool IsInEpilogV2(
    const uint8_t* HostBase, uint64_t ModSize,
    const RUNTIME_FUNCTION_ENTRY* RtFunc, const UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t ControlPcRva)
{
    if (!HostBase || !RtFunc || !UnwindInfo) {
        return false;
    }
    if (RtFunc->EndAddress > ModSize || RtFunc->BeginAddress >= RtFunc->EndAddress) {
        return false;
    }
    const uint8_t Version = UnwindInfo->VersionFlags & 0x07u;
    if (Version != 2u || UnwindInfo->CountOfCodes == 0) {
        return false;
    }
    const uint8_t* UnwPtr = (const uint8_t*)UnwindInfo;
    if (UnwPtr < HostBase || (uint64_t)(UnwPtr - HostBase) >= ModSize) {
        return false;
    }
    const uint64_t UnwOff = (uint64_t)(UnwPtr - HostBase);
    if (UnwOff + sizeof(UNWIND_INFO_HEADER) +
        (uint64_t)UnwindInfo->CountOfCodes * sizeof(UNWIND_CODE) > ModSize) {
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

    // Flag OpInfo & 1 indicates a single epilog located at the end of the function.
    if (Codes[0].OpInfo & 1u) {
        if (RtFunc->EndAddress >= EpilogLen) {
            const uint32_t EpStart = RtFunc->EndAddress - EpilogLen;
            if (EpStart >= RtFunc->BeginAddress && EpStart < RtFunc->EndAddress &&
                ControlPcRva >= EpStart && ControlPcRva < RtFunc->EndAddress) {
                return true;
            }
        }
    }

    for (uint8_t I = 1; I < Count && Codes[I].UnwindOp == UWOP_EPILOG; ++I) {
        const uint32_t OffFromEnd = ((uint32_t)Codes[I].OpInfo << 8) | (uint32_t)Codes[I].CodeOffset;
        if (OffFromEnd == 0 || OffFromEnd > RtFunc->EndAddress) {
            continue;
        }
        const uint32_t EpStart = RtFunc->EndAddress - OffFromEnd;
        if (EpStart < RtFunc->BeginAddress || EpStart >= RtFunc->EndAddress) {
            continue;
        }
        uint64_t EpEnd = (uint64_t)EpStart + (uint64_t)EpilogLen;
        if (EpEnd > RtFunc->EndAddress) {
            EpEnd = RtFunc->EndAddress;
        }
        if ((uint64_t)ControlPcRva >= EpStart && (uint64_t)ControlPcRva < EpEnd) {
            return true;
        }
    }

    return false;
}

bool TryUnwindEpilogV2(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t ModSize,
    const RUNTIME_FUNCTION_ENTRY* RtFunc, const UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t InOutGprs[16],
    uint64_t* OutReturnAddr, uint64_t* OutCallerRsp)
{
    if (!Uc || !IsInEpilogV2(HostBase, ModSize, RtFunc, UnwindInfo, ControlPcRva)) {
        return false;
    }
    return EmulateEpilogAt(Uc, HostBase, ModSize, ControlPcRva, InOutRsp, InOutGprs, OutReturnAddr, OutCallerRsp);
}

} // namespace SehDetail
