#include "core/exec/instruction_emulator.h"
#include "core/exec/insn_emulator_internal.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exception/seh_dispatch.h"
#include "api/nt/nt_memory.h"
#include "host/config/kevlar_telemetry.h"
#include <random>
#include <immintrin.h>
#include <Logger/Logger.h>

static thread_local std::mt19937_64 RandGen{std::random_device{}()};

std::unordered_map<uint64_t, std::vector<uint8_t>> YmmPatchMap;

InsnEmulator::PendingInsnFault& InsnEmulator::GetPendingInsnFault() {
    static thread_local PendingInsnFault State = {};
    return State;
}

namespace {
bool IsCanonicalVa(uint64_t Va) {
    int64_t Top = ((int64_t)Va) >> 47;
    return Top == 0 || Top == -1;
}

std::mutex gXcr0Mu;
std::unordered_map<uc_engine*, uint64_t> gEngineXcr0;

uint64_t GetSupportedXcr0Mask() {
    uint64_t Mask = 0x3ULL; // x87 | SSE
    const auto& Prof = KevlarTelemetry::GetProfileRef();
    if (Prof.Loaded) {
        uint64_t Key0D = (0x0DULL << 32);
        auto SubIt = Prof.CpuidSubLeaves.find(Key0D);
        if (SubIt != Prof.CpuidSubLeaves.end()) {
            Mask = ((uint64_t)SubIt->second[3] << 32) | (uint64_t)SubIt->second[0];
        } else {
            auto LeafIt = Prof.CpuidLeaves.find(0x0Du);
            if (LeafIt != Prof.CpuidLeaves.end())
                Mask = ((uint64_t)LeafIt->second[3] << 32) | (uint64_t)LeafIt->second[0];
        }
        if (Mask == 0) Mask = 0x3ULL;
    }
    return Mask;
}

void GetSupportedPmuCounterLimits(uint32_t& OutMaxGp, uint32_t& OutMaxFixed) {
    OutMaxGp = 4u;
    OutMaxFixed = 3u;
    const auto& Prof = KevlarTelemetry::GetProfileRef();
    if (Prof.Loaded) {
        uint32_t Eax0A = 0, Edx0A = 0;
        bool Found = false;
        auto SubIt = Prof.CpuidSubLeaves.find(0x0AULL << 32);
        if (SubIt != Prof.CpuidSubLeaves.end()) {
            Eax0A = SubIt->second[0]; Edx0A = SubIt->second[3]; Found = true;
        } else if (auto LeafIt = Prof.CpuidLeaves.find(0x0Au); LeafIt != Prof.CpuidLeaves.end()) {
            Eax0A = LeafIt->second[0]; Edx0A = LeafIt->second[3]; Found = true;
        }
        if (Found && (Eax0A & 0xFFu) != 0u) {
            uint32_t Gp = (Eax0A >> 8) & 0xFFu;
            uint32_t Fx = Edx0A & 0x1Fu;
            if (Gp > 0 && Gp <= 8u) OutMaxGp = Gp;
            if (Fx > 0 && Fx <= 4u) OutMaxFixed = Fx;
        }
    }
}

uint64_t ReadEngineXcr0(uc_engine* Uc) {
    uint64_t Def = GetSupportedXcr0Mask();
    std::lock_guard<std::mutex> Guard(gXcr0Mu);
    auto It = gEngineXcr0.find(Uc);
    return (It != gEngineXcr0.end()) ? It->second : Def;
}

void WriteEngineXcr0(uc_engine* Uc, uint64_t Val) {
    std::lock_guard<std::mutex> Guard(gXcr0Mu);
    gEngineXcr0[Uc] = Val;
}

bool RequireRing0OrGp(uc_engine* Uc) {
    uint16_t Cs = 0x10;
    uc_reg_read(Uc, UC_X86_REG_CS, &Cs);
    if ((Cs & 3u) != 0u) {
        InsnEmulator::GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
        return false;
    }
    return true;
}

bool ValidateAndEnsureGuestRange(uc_engine* Uc, uint64_t Addr, size_t Size, bool IsWrite, uint64_t& OutFaultAddr) {
    if (!Uc || Size == 0) {
        OutFaultAddr = Addr;
        return false;
    }
    uint64_t EndAddr = Addr + (uint64_t)Size - 1ULL;
    if (EndAddr < Addr || !IsCanonicalVa(Addr) || !IsCanonicalVa(EndAddr)) {
        OutFaultAddr = 0xFFFFFFFFFFFFFFFFULL;
        return false;
    }

    const uint32_t ReqPerm = IsWrite ? UC_PROT_WRITE : UC_PROT_READ;
    if (!GuestPageTables::HasAnyCr3Overrides() &&
        !GuestPageTables::IsSelfRefVa(Addr) &&
        !GuestPageTables::IsPfnDatabaseVa(Addr)) {
        uint64_t AllocBase = 0, AllocSize = 0;
        void* AllocHost = nullptr;
        if (UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize) &&
            AllocHost &&
            EndAddr < AllocBase + AllocSize &&
            !(Addr < GuestPageTables::kSelfRefWindowStart && EndAddr >= GuestPageTables::kSelfRefWindowStart) &&
            !(Addr < GuestPageTables::kPfnDatabaseBaseVa && EndAddr >= GuestPageTables::kPfnDatabaseBaseVa)) {
            if (!UnicornMem::HasProtectionOverrides()) {
                return true;
            }
            uint64_t FastPageStart = Addr & ~0xFFFULL;
            uint64_t FastPageEnd = EndAddr & ~0xFFFULL;
            for (uint64_t Page = FastPageStart; Page <= FastPageEnd; Page += 0x1000ULL) {
                if ((UnicornMem::GetPageProtection(Page, UC_PROT_ALL) & ReqPerm) != ReqPerm) {
                    OutFaultAddr = (Page == FastPageStart) ? Addr : Page;
                    return false;
                }
            }
            return true;
        }
    }
    uint64_t PageStart = Addr & ~0xFFFULL;
    uint64_t PageEnd = EndAddr & ~0xFFFULL;

    for (uint64_t Page = PageStart; Page <= PageEnd; Page += 0x1000ULL) {
        bool FoundInUc = false;
        bool PermOk = false;
        uc_mem_region* Regions = nullptr;
        uint32_t RegionCount = 0;
        if (uc_mem_regions(Uc, &Regions, &RegionCount) == UC_ERR_OK && Regions) {
            for (uint32_t I = 0; I < RegionCount; ++I) {
                if (Page >= Regions[I].begin && Page <= Regions[I].end) {
                    FoundInUc = true;
                    PermOk = ((Regions[I].perms & ReqPerm) == ReqPerm);
                    break;
                }
            }
            uc_free(Regions);
        }
        if (FoundInUc) {
            if (GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Page)) {
                OutFaultAddr = (Page == PageStart) ? Addr : Page;
                return false;
            }
            uint32_t EffectivePerms = UnicornMem::GetPageProtection(Page, UC_PROT_ALL);
            if (!PermOk || (EffectivePerms & ReqPerm) != ReqPerm) {
                OutFaultAddr = (Page == PageStart) ? Addr : Page;
                return false;
            }
            continue;
        }

        if (GuestPageTables::IsSelfRefVa(Page)) {
            if (GuestPageTables::TryMapSelfRefPageOnEngine(Uc, Page)) {
                continue;
            }
            OutFaultAddr = (Page == PageStart) ? Addr : Page;
            return false;
        }
        if (GuestPageTables::IsPfnDatabaseVa(Page)) {
            if ((ReqPerm & UC_PROT_EXEC) == 0 && GuestPageTables::TryMapPfnDatabasePageOnEngine(Uc, Page)) {
                continue;
            }
            OutFaultAddr = (Page == PageStart) ? Addr : Page;
            return false;
        }

        if (GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Page)) {
            OutFaultAddr = (Page == PageStart) ? Addr : Page;
            return false;
        }
        {
            uint32_t OvPerms = UC_PROT_NONE;
            if (GuestPageTables::TryMapCr3OverridePageOnEngine(Uc, Page, OvPerms)) {
                if ((OvPerms & ReqPerm) != ReqPerm) {
                    OutFaultAddr = (Page == PageStart) ? Addr : Page;
                    return false;
                }
                continue;
            }
        }

        uint64_t AllocBase = 0, AllocSize = 0;
        void* AllocHost = nullptr;
        if (UnicornMem::FindAllocation(Page, AllocBase, AllocHost, AllocSize) && AllocHost) {
            uint32_t PagePerms = UnicornMem::GetPageProtection(Page, UC_PROT_ALL);
            void* HostPage = (uint8_t*)AllocHost + (Page - AllocBase);
            bool Mapped = false;
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                Mapped = (uc_mem_map_ptr(Uc, Page, 0x1000, PagePerms, HostPage) == UC_ERR_OK);
            }
            if ((PagePerms & ReqPerm) != ReqPerm) {
                OutFaultAddr = (Page == PageStart) ? Addr : Page;
                return false;
            }
            if (Mapped) {
                continue;
            }
        }
        if (void* ProcHost = ProcessVmManager::ResolveVaToHostPtr(Page)) {
            uint32_t PagePerms = UnicornMem::GetPageProtection(Page, UC_PROT_ALL);
            bool Mapped = false;
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                Mapped = (uc_mem_map_ptr(Uc, Page, 0x1000, PagePerms, ProcHost) == UC_ERR_OK);
            }
            if ((PagePerms & ReqPerm) != ReqPerm) {
                OutFaultAddr = (Page == PageStart) ? Addr : Page;
                return false;
            }
            if (Mapped) {
                continue;
            }
        }

        OutFaultAddr = (Page == PageStart) ? Addr : Page;
        return false;
    }
    return true;
}
} // namespace

bool InsnMemRead(uc_engine* Uc, uint64_t Addr, void* Out, size_t Size) {
    uint64_t FaultAddr = Addr;
    if (!ValidateAndEnsureGuestRange(Uc, Addr, Size, false, FaultAddr) ||
        uc_mem_read(Uc, Addr, Out, Size) != UC_ERR_OK) {
        InsnEmulator::GetPendingInsnFault() = { true, STATUS_ACCESS_VIOLATION_EX, FaultAddr, 0ULL };
        return false;
    }
    return true;
}

bool InsnMemWrite(uc_engine* Uc, uint64_t Addr, const void* In, size_t Size) {
    uint64_t FaultAddr = Addr;
    if (!ValidateAndEnsureGuestRange(Uc, Addr, Size, true, FaultAddr) ||
        uc_mem_write(Uc, Addr, In, Size) != UC_ERR_OK) {
        InsnEmulator::GetPendingInsnFault() = { true, STATUS_ACCESS_VIOLATION_EX, FaultAddr, 1ULL };
        return false;
    }
    uint64_t EndAddr = Addr + (uint64_t)Size - 1ULL;
    if (Addr <= GuestPageTables::kSelfRefWindowEnd && EndAddr >= GuestPageTables::kSelfRefWindowStart) {
        GuestPageTables::ApplySelfRefWriteThroughBuffer(Uc, Addr, In, Size);
    }
    return true;
}

void InsnEmulator::Initialize() {
    InitCrc32cTable();
}

void InsnEmulator::ClearEngineXcr0(uc_engine* Uc) {
    std::lock_guard<std::mutex> Guard(gXcr0Mu);
    if (!Uc) gEngineXcr0.clear();
    else gEngineXcr0.erase(Uc);
}

uint64_t InsnEmulator::GetEngineXcr0(uc_engine* Uc) {
    return ReadEngineXcr0(Uc);
}

void InsnEmulator::SetEngineXcr0(uc_engine* Uc, uint64_t Val) {
    WriteEngineXcr0(Uc, Val);
}

void InsnEmulator::PatchYmmInstructions(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize) {
    // Non-destructive YMM code-section discovery: never mutate guest .text/.rdata/.data bytes in place.
    (void)Uc;
    if (!DriverBase || DriverSize < 0x1000) return;
    std::vector<uint8_t> Hdr(0x1000);
    if (uc_mem_read(Uc, DriverBase, Hdr.data(), Hdr.size()) != UC_ERR_OK) return;
    auto* Dos = (const IMAGE_DOS_HEADER*)Hdr.data();
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 ||
        (size_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > Hdr.size())
        return;
    auto* Nt = (const IMAGE_NT_HEADERS64*)(Hdr.data() + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return;
    const auto* Sec = IMAGE_FIRST_SECTION(Nt);
    int DiscoveredCount = 0;
    for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; ++S) {
        if ((Sec[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
            continue;
        uint64_t SecRva = Sec[S].VirtualAddress;
        uint64_t SecLen = Sec[S].Misc.VirtualSize ? Sec[S].Misc.VirtualSize : Sec[S].SizeOfRawData;
        if (SecRva >= DriverSize) continue;
        if (SecRva + SecLen > DriverSize) SecLen = DriverSize - SecRva;
        std::vector<uint8_t> Code((size_t)SecLen);
        if (uc_mem_read(Uc, DriverBase + SecRva, Code.data(), Code.size()) != UC_ERR_OK)
            continue;
        uint64_t Offset = 0;
        while (Offset < SecLen) {
            size_t Remaining = (size_t)(SecLen - Offset);
            if (Remaining > 15) Remaining = 15;
            ZydisDecodedInstruction Instr;
            ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code.data() + Offset, Remaining, &Instr, Operands)) ||
                Instr.length == 0) {
                Offset++;
                continue;
            }
            for (int I = 0; I < Instr.operand_count_visible; I++) {
                if (Operands[I].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    Operands[I].reg.value >= ZYDIS_REGISTER_YMM0 &&
                    Operands[I].reg.value <= ZYDIS_REGISTER_YMM15) {
                    DiscoveredCount++;
                    break;
                }
            }
            Offset += Instr.length;
        }
    }
    Logger::Log("{CYN}PatchYmmInstructions: discovered %d YMM instructions in executable sections (zero-patch mode){RESET}\n",
        DiscoveredCount);
}

bool InsnEmulator::TryEmulate(uc_engine* Uc, uint64_t Rip) {
    GetPendingInsnFault() = {};
    uint8_t Code[16] = {};
    auto YmmIt = YmmPatchMap.find(Rip);
    if (YmmIt != YmmPatchMap.end()) {
        size_t CopyLen = YmmIt->second.size();
        if (CopyLen > 16) CopyLen = 16;
        memcpy(Code, YmmIt->second.data(), CopyLen);
    } else {
        if (uc_mem_read(Uc, Rip, Code, 16) != UC_ERR_OK) return false;
    }

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, 16, &Instr, Operands)))
        return false;

    switch (Instr.mnemonic) {

    case ZYDIS_MNEMONIC_RDRAND: {
        int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
        if (!DstUc) return false;

        uint64_t Val = RandGen();
        int RegSize = Operands[0].size / 8;
        if (RegSize == 2) {
            uint64_t Prev = 0;
            uc_reg_read(Uc, DstUc, &Prev);
            Val = (Prev & ~0xFFFFULL) | (Val & 0xFFFFULL);
        } else if (RegSize == 4) {
            Val &= 0xFFFFFFFFULL;
        }
        uc_reg_write(Uc, DstUc, &Val);

        uint64_t Rflags = 0;
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
        Rflags &= ~((1ULL << 11) | (1ULL << 7) | (1ULL << 6) | (1ULL << 4) | (1ULL << 2));
        Rflags |= 1;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);
        break;
    }

    case ZYDIS_MNEMONIC_RDSEED: {
        int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
        if (!DstUc) return false;

        uint64_t Val = RandGen();
        int RegSize = Operands[0].size / 8;
        if (RegSize == 2) {
            uint64_t Prev = 0;
            uc_reg_read(Uc, DstUc, &Prev);
            Val = (Prev & ~0xFFFFULL) | (Val & 0xFFFFULL);
        } else if (RegSize == 4) {
            Val &= 0xFFFFFFFFULL;
        }
        uc_reg_write(Uc, DstUc, &Val);

        uint64_t Rflags = 0;
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
        Rflags &= ~((1ULL << 11) | (1ULL << 7) | (1ULL << 6) | (1ULL << 4) | (1ULL << 2));
        Rflags |= 1;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);
        break;
    }

    case ZYDIS_MNEMONIC_XGETBV: {
        uint64_t Cr4 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR4, &Cr4);
        if ((Cr4 & (1ULL << 18)) == 0) {
            return false; // CR4.OSXSAVE == 0 raises #UD
        }
        uint64_t Ecx = 0;
        uc_reg_read(Uc, UC_X86_REG_ECX, &Ecx);
        if ((uint32_t)Ecx != 0u) {
            // Invalid XCR index raises #GP(0) -> Windows KiGeneralProtectionFault reports STATUS_ACCESS_VIOLATION (-1)
            GetPendingInsnFault() = { true, STATUS_ACCESS_VIOLATION_EX, 0xFFFFFFFFFFFFFFFFULL, 0ULL };
            return false;
        }
        uint64_t Result = ReadEngineXcr0(Uc);
        uint64_t Eax = Result & 0xFFFFFFFF;
        uint64_t Edx = (Result >> 32) & 0xFFFFFFFF;
        uc_reg_write(Uc, UC_X86_REG_RAX, &Eax);
        uc_reg_write(Uc, UC_X86_REG_RDX, &Edx);
        break;
    }

    case ZYDIS_MNEMONIC_XSETBV: {
        uint64_t Cr4 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR4, &Cr4);
        if ((Cr4 & (1ULL << 18)) == 0) {
            return false; // CR4.OSXSAVE == 0 raises #UD
        }
        if (!RequireRing0OrGp(Uc)) return false;
        uint64_t Ecx = 0, Rax = 0, Rdx = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Ecx);
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        uint64_t NewXcr0 = ((uint64_t)(uint32_t)Rdx << 32) | (uint64_t)(uint32_t)Rax;
        uint64_t AllowedMask = GetSupportedXcr0Mask();
        const bool BadMpx = ((NewXcr0 & 0x18ULL) != 0ULL && (NewXcr0 & 0x18ULL) != 0x18ULL);
        const bool BadAvx512 = ((NewXcr0 & 0xE0ULL) != 0ULL &&
                                ((NewXcr0 & 0xE0ULL) != 0xE0ULL || (NewXcr0 & 0x6ULL) != 0x6ULL));
        if ((uint32_t)Ecx != 0u ||
            (NewXcr0 & 1ULL) == 0ULL ||
            ((NewXcr0 & 4ULL) != 0ULL && (NewXcr0 & 2ULL) == 0ULL) ||
            BadMpx || BadAvx512 ||
            (NewXcr0 & ~AllowedMask) != 0ULL) {
            GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
            return false;
        }
        WriteEngineXcr0(Uc, NewXcr0);
        break;
    }

    case ZYDIS_MNEMONIC_INVLPG: {
        if (!RequireRing0OrGp(Uc)) return false;
        if (Instr.operand_count_visible >= 1 && Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t TargetVa = ComputeAddr(Uc, Operands[0], Instr, Rip);
            GuestPageTables::SyncEnginePageFromGuestPte(Uc, TargetVa);
        }
        break;
    }

    case ZYDIS_MNEMONIC_WBINVD:
    case ZYDIS_MNEMONIC_INVD: {
        if (!RequireRing0OrGp(Uc)) return false;
        break;
    }

    case ZYDIS_MNEMONIC_CLTS: {
        if (!RequireRing0OrGp(Uc)) return false;
        uint64_t Cr0 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR0, &Cr0);
        Cr0 &= ~(1ULL << 3);
        uc_reg_write(Uc, UC_X86_REG_CR0, &Cr0);
        break;
    }

    case ZYDIS_MNEMONIC_INVPCID: {
        if (!RequireRing0OrGp(Uc)) return false;
        if (Instr.operand_count_visible < 2 ||
            Operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
            Operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY) {
            return false;
        }
        int TypeUc = ZydisRegToUcGpr(Operands[0].reg.value);
        if (!TypeUc) return false;
        uint64_t InvType = 0;
        uc_reg_read(Uc, TypeUc, &InvType);
        if (InvType > 3ULL) {
            GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
            return false;
        }
        uint64_t DescAddr = ComputeAddr(Uc, Operands[1], Instr, Rip);
        uint64_t Desc[2] = {};
        if (!InsnMemRead(Uc, DescAddr, Desc, sizeof(Desc)))
            return false;
        uint64_t Cr4 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR4, &Cr4);
        bool Pcide = (Cr4 & (1ULL << 17)) != 0;
        const bool NonZeroPcid = (Desc[0] & 0xFFFULL) != 0ULL;
        if ((Desc[0] & ~0xFFFULL) != 0ULL ||
            ((InvType == 2ULL || InvType == 3ULL) && NonZeroPcid) ||
            (!Pcide && (InvType == 0ULL || InvType == 1ULL) && NonZeroPcid) ||
            (InvType == 0ULL && !IsCanonicalVa(Desc[1]))) {
            GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
            return false;
        }
        if (InvType == 0ULL) {
            GuestPageTables::SyncEnginePageFromGuestPte(Uc, Desc[1]);
        } else {
            GuestPageTables::InvalidateEngineSelfRefMappings(Uc, true);
            GuestPageTables::ApplyCr3OverridesToEngine(Uc);
            GuestPageTables::RequestGlobalTlbShootdown();
        }
        break;
    }

    case ZYDIS_MNEMONIC_RDPMC: {
        uint16_t Cs = 0x10;
        uint64_t Cr4 = 0;
        uc_reg_read(Uc, UC_X86_REG_CS, &Cs);
        uc_reg_read(Uc, UC_X86_REG_CR4, &Cr4);
        if ((Cs & 3u) != 0u && (Cr4 & (1ULL << 8) /*CR4.PCE*/) == 0ULL) {
            GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
            return false;
        }
        uint64_t Rcx = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uint32_t Counter = (uint32_t)Rcx;
        bool FastRead32 = (Counter & 0x80000000u) != 0;
        bool FixedCtr   = (Counter & 0x40000000u) != 0;
        uint32_t Idx    = Counter & 0x3FFFFFFFu;
        uint32_t MaxGp = 4u, MaxFixed = 3u;
        GetSupportedPmuCounterLimits(MaxGp, MaxFixed);
        uint64_t Val    = 0;
        if (FixedCtr) {
            if (Idx >= MaxFixed) {
                GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
                return false;
            }
            Val = UnicornEmu::GetMsrValue(Uc, 0x309u + Idx);
        } else {
            if (Idx >= MaxGp) {
                GetPendingInsnFault() = { true, 0xC0000096u, 0ULL, 0ULL };
                return false;
            }
            Val = UnicornEmu::GetMsrValue(Uc, 0xC1u + Idx);
        }
        Val &= FastRead32 ? 0xFFFFFFFFULL : 0x0000FFFFFFFFFFFFULL;
        uint64_t Eax = Val & 0xFFFFFFFFULL;
        uint64_t Edx = (Val >> 32) & 0xFFFFFFFFULL;
        uc_reg_write(Uc, UC_X86_REG_RAX, &Eax);
        uc_reg_write(Uc, UC_X86_REG_RDX, &Edx);
        break;
    }

    case ZYDIS_MNEMONIC_PINSRB: {
        XMM128 Dst;
        if (!ReadXmm(Uc, Operands[0].reg.value, Dst)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[1], Instr, Rip, Val, 1)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0xF;
        ((uint8_t*)Dst.L)[Idx] = (uint8_t)Val;
        WriteXmm(Uc, Operands[0].reg.value, Dst);
        break;
    }

    case ZYDIS_MNEMONIC_PINSRW: {
        XMM128 Dst;
        if (!ReadXmm(Uc, Operands[0].reg.value, Dst)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[1], Instr, Rip, Val, 2)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x7;
        ((uint16_t*)Dst.L)[Idx] = (uint16_t)Val;
        WriteXmm(Uc, Operands[0].reg.value, Dst);
        break;
    }

    case ZYDIS_MNEMONIC_PINSRD: {
        XMM128 Dst;
        if (!ReadXmm(Uc, Operands[0].reg.value, Dst)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[1], Instr, Rip, Val, 4)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x3;
        Dst.L[Idx] = (uint32_t)Val;
        WriteXmm(Uc, Operands[0].reg.value, Dst);
        break;
    }

    case ZYDIS_MNEMONIC_PINSRQ: {
        XMM128 Dst;
        if (!ReadXmm(Uc, Operands[0].reg.value, Dst)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[1], Instr, Rip, Val, 8)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x1;
        Dst.L[Idx * 2]     = (uint32_t)Val;
        Dst.L[Idx * 2 + 1] = (uint32_t)(Val >> 32);
        WriteXmm(Uc, Operands[0].reg.value, Dst);
        break;
    }

    case ZYDIS_MNEMONIC_VPINSRB: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[2], Instr, Rip, Val, 1)) return false;
        uint8_t Idx = (uint8_t)Operands[3].imm.value.u & 0xF;
        ((uint8_t*)Src.L)[Idx] = (uint8_t)Val;
        WriteXmmZeroUpper(Uc, Operands[0].reg.value, Src);
        break;
    }

    case ZYDIS_MNEMONIC_VPINSRW: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[2], Instr, Rip, Val, 2)) return false;
        uint8_t Idx = (uint8_t)Operands[3].imm.value.u & 0x7;
        ((uint16_t*)Src.L)[Idx] = (uint16_t)Val;
        WriteXmmZeroUpper(Uc, Operands[0].reg.value, Src);
        break;
    }

    case ZYDIS_MNEMONIC_VPINSRD: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[2], Instr, Rip, Val, 4)) return false;
        uint8_t Idx = (uint8_t)Operands[3].imm.value.u & 0x3;
        Src.L[Idx] = (uint32_t)Val;
        WriteXmmZeroUpper(Uc, Operands[0].reg.value, Src);
        break;
    }

    case ZYDIS_MNEMONIC_VPINSRQ: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint64_t Val = 0;
        if (!ReadGprOperand(Uc, Operands[2], Instr, Rip, Val, 8)) return false;
        uint8_t Idx = (uint8_t)Operands[3].imm.value.u & 0x1;
        Src.L[Idx * 2]     = (uint32_t)Val;
        Src.L[Idx * 2 + 1] = (uint32_t)(Val >> 32);
        WriteXmmZeroUpper(Uc, Operands[0].reg.value, Src);
        break;
    }

    case ZYDIS_MNEMONIC_PEXTRB: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0xF;
        uint8_t ByteVal = ((uint8_t*)Src.L)[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = ByteVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &ByteVal, 1)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_PEXTRW: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x7;
        uint16_t WordVal = ((uint16_t*)Src.L)[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = WordVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &WordVal, 2)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_PEXTRD: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x3;
        uint32_t DwordVal = Src.L[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = DwordVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &DwordVal, 4)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_PEXTRQ: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x1;
        uint64_t QwordVal = ((uint64_t)Src.L[Idx * 2 + 1] << 32) | Src.L[Idx * 2];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uc_reg_write(Uc, DstUc, &QwordVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &QwordVal, 8)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPEXTRB: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0xF;
        uint8_t ByteVal = ((uint8_t*)Src.L)[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = ByteVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &ByteVal, 1)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPEXTRW: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x7;
        uint16_t WordVal = ((uint16_t*)Src.L)[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = WordVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &WordVal, 2)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPEXTRD: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x3;
        uint32_t DwordVal = Src.L[Idx];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uint64_t WriteVal = DwordVal;
            uc_reg_write(Uc, DstUc, &WriteVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &DwordVal, 4)) return false;
        } else return false;
        break;
    }

    case ZYDIS_MNEMONIC_VPEXTRQ: {
        XMM128 Src;
        if (!ReadXmm(Uc, Operands[1].reg.value, Src)) return false;
        uint8_t Idx = (uint8_t)Operands[2].imm.value.u & 0x1;
        uint64_t QwordVal = ((uint64_t)Src.L[Idx * 2 + 1] << 32) | Src.L[Idx * 2];
        if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int DstUc = ZydisRegToUcGpr(Operands[0].reg.value);
            if (!DstUc) return false;
            uc_reg_write(Uc, DstUc, &QwordVal);
        } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t Addr = ComputeAddr(Uc, Operands[0], Instr, Rip);
            if (!InsnMemWrite(Uc, Addr, &QwordVal, 8)) return false;
        } else return false;
        break;
    }

    default:
        if (Instr.mnemonic == ZYDIS_MNEMONIC_INT1) {
            InsnEmulator::GetPendingInsnFault() = { true, STATUS_SINGLE_STEP_EX, 0ULL, 0ULL };
            return false;
        }
        if (TryEmulateCrypto(Uc, Instr, Operands, Rip))
            break;
        if (TryEmulateAvx(Uc, Instr, Operands, Rip))
            break;
        if (TryEmulateAvxExt(Uc, Instr, Operands, Rip))
            break;
        if (TryHostStepSimd(Uc, Instr, Operands, Rip, Code))
            break;
        return false;
    }

    uint64_t NewRip = Rip + Instr.length;
    uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
    return true;
}
