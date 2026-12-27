#include "core/diagnostics/diag_center.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/unicorn_memory.h"
#include <Logger/Logger.h>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace {

bool GetValidatedPe64Headers(
    const void* HostPtr,
    uint64_t ModSize,
    PIMAGE_NT_HEADERS64& OutNt,
    uint64_t& OutSecTableOff,
    uint16_t& OutNumSections)
{
    OutNt = nullptr;
    OutSecTableOff = 0;
    OutNumSections = 0;
    if (!HostPtr || ModSize < sizeof(IMAGE_DOS_HEADER))
        return false;
    const auto* Base = (const uint8_t*)HostPtr;
    const auto* Dos = (const IMAGE_DOS_HEADER*)Base;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0)
        return false;
    const uint64_t NtOff = (uint64_t)(uint32_t)Dos->e_lfanew;
    if (NtOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(uint16_t) > ModSize)
        return false;
    auto* Nt = (PIMAGE_NT_HEADERS64)(Base + NtOff);
    if (Nt->Signature != IMAGE_NT_SIGNATURE)
        return false;
    if (Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;
    const uint64_t OptSize = (uint64_t)Nt->FileHeader.SizeOfOptionalHeader;
    if (OptSize < sizeof(IMAGE_OPTIONAL_HEADER64))
        return false;
    const uint64_t SecOff = NtOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + OptSize;
    if (SecOff > ModSize)
        return false;
    const uint64_t NumSec = (uint64_t)Nt->FileHeader.NumberOfSections;
    if (NumSec > 256ULL || SecOff + NumSec * sizeof(IMAGE_SECTION_HEADER) > ModSize)
        return false;
    OutNt = Nt;
    OutSecTableOff = SecOff;
    OutNumSections = Nt->FileHeader.NumberOfSections;
    return true;
}

bool IsRangeInModule(uint64_t ModSize, uint64_t Rva, uint64_t Len) {
    return Rva <= ModSize && Len <= (ModSize - Rva);
}

bool IsCStringInModule(const uint8_t* Base, uint64_t ModSize, uint64_t Rva, size_t MaxLen = 256) {
    if (Rva >= ModSize) return false;
    const uint64_t Limit = (ModSize - Rva < MaxLen) ? (ModSize - Rva) : MaxLen;
    for (uint64_t I = 0; I < Limit; ++I) {
        if (Base[Rva + I] == '\0') return true;
    }
    return false;
}

} // namespace

bool DiagCenter::IsStackVa(uint64_t Va) {
    return (Va >= STACK_BASE_UC && Va < STACK_BASE_UC + STACK_SIZE_UC);
}

bool DiagCenter::IsEmulatorSentinelVa(uint64_t Va) {
    return (Va >= SENTINEL_BASE_UC && Va < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE);
}

bool DiagCenter::IsStringLikeData(uint64_t Va) {
    if (Va == 0) return false;
    uint8_t Lo = (uint8_t)(Va & 0xFF);
    uint8_t Hi = (uint8_t)((Va >> 8) & 0xFF);
    if (Lo >= 0x20 && Lo <= 0x7E && Hi >= 0x20 && Hi <= 0x7E) return true;
    uint8_t B3 = (uint8_t)((Va >> 16) & 0xFF);
    uint8_t B4 = (uint8_t)((Va >> 24) & 0xFF);
    if (Lo >= 0x20 && Lo <= 0x7E && Hi == 0 && B3 == 0 && B4 == 0) return true;
    return false;
}

bool DiagCenter::IsMappedExecutable(uint64_t Va) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            return (Region.Perms & UC_PROT_EXEC) != 0;
        }
    }
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            return true;
        }
    }
    return false;
}

bool DiagCenter::ResolveVaToModuleSpan(uint64_t Va, uint64_t& OutBase, uint64_t& OutSize, uint32_t& OutRva, char* OutModName, size_t NameSize) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            OutBase = Region.UcBase;
            OutSize = Region.Size;
            OutRva = (uint32_t)(Va - Region.UcBase);
            if (OutModName && NameSize > 0) {
                strncpy(OutModName, Region.Name.c_str(), NameSize - 1);
                OutModName[NameSize - 1] = '\0';
            }
            return true;
        }
    }
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            OutBase = Mod.UcBase;
            OutSize = Mod.Size;
            OutRva = (uint32_t)(Va - Mod.UcBase);
            if (OutModName && NameSize > 0) {
                strncpy(OutModName, Mod.Name.c_str(), NameSize - 1);
                OutModName[NameSize - 1] = '\0';
            }
            return true;
        }
    }
    OutBase = 0;
    OutSize = 0;
    OutRva = 0;
    if (OutModName && NameSize > 0) OutModName[0] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToModule(uint64_t Va, uint64_t& OutBase, uint32_t& OutRva, char* OutModName, size_t NameSize) {
    uint64_t ModSize = 0;
    return ResolveVaToModuleSpan(Va, OutBase, ModSize, OutRva, OutModName, NameSize);
}

bool DiagCenter::ResolveVaToRegionName(uint64_t Va, char* OutName, size_t NameSize) {
    std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
    for (auto& Region : UnicornEmu::MappedRegions) {
        if (Va >= Region.UcBase && Va < Region.UcBase + Region.Size) {
            strncpy(OutName, Region.Name.c_str(), NameSize - 1);
            OutName[NameSize - 1] = '\0';
            return true;
        }
    }
    if (Va >= KUSD_BASE_UC && Va < KUSD_BASE_UC + 0x1000) {
        strncpy(OutName, "KUSER_SHARED_DATA", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= HYPERVISOR_SHARED_PAGE_BASE_UC && Va < HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000) {
        strncpy(OutName, "HV_SHARED_PAGE", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= POOL_BASE_UC && Va < POOL_BASE_UC + 0x200000000ULL) {
        strncpy(OutName, "Pool", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= STACK_BASE_UC && Va < STACK_BASE_UC + STACK_SIZE_UC) {
        strncpy(OutName, "Stack", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    if (Va >= SENTINEL_BASE_UC && Va < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        strncpy(OutName, "Sentinel", NameSize - 1);
        OutName[NameSize - 1] = '\0';
        return true;
    }
    OutName[0] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToPeSection(uint64_t Va, char* OutSection, size_t SecSize) {
    if (!OutSection || SecSize == 0) return false;
    uint64_t Base = 0, ModSize = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModuleSpan(Va, Base, ModSize, Rva, ModName, sizeof(ModName))) {
        OutSection[0] = '\0';
        return false;
    }

    void* HostPtr = UnicornMem::UcToHost(Base);
    PIMAGE_NT_HEADERS64 Nt = nullptr;
    uint64_t SecTableOff = 0;
    uint16_t NumSections = 0;
    if (!GetValidatedPe64Headers(HostPtr, ModSize, Nt, SecTableOff, NumSections)) {
        OutSection[0] = '\0';
        return false;
    }

    auto* SectionHdr = (const IMAGE_SECTION_HEADER*)((const uint8_t*)HostPtr + SecTableOff);
    for (uint16_t I = 0; I < NumSections; I++) {
        uint32_t SecVa = SectionHdr[I].VirtualAddress;
        uint32_t SecSz = SectionHdr[I].Misc.VirtualSize ? SectionHdr[I].Misc.VirtualSize : SectionHdr[I].SizeOfRawData;
        if (Rva >= SecVa && (uint64_t)(Rva - SecVa) < (uint64_t)SecSz) {
            char SecName[9] = {};
            memcpy(SecName, SectionHdr[I].Name, 8);
            strncpy(OutSection, SecName, SecSize - 1);
            OutSection[SecSize - 1] = '\0';
            return true;
        }
    }

    strncpy(OutSection, "???", SecSize - 1);
    OutSection[SecSize - 1] = '\0';
    return false;
}

bool DiagCenter::ResolveVaToSymbol(uint64_t Va, char* OutSym, size_t SymSize) {
    if (!OutSym || SymSize == 0) return false;
    uint64_t Base = 0, ModSize = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModuleSpan(Va, Base, ModSize, Rva, ModName, sizeof(ModName))) {
        OutSym[0] = '\0';
        return false;
    }

    void* HostPtr = UnicornMem::UcToHost(Base);
    PIMAGE_NT_HEADERS64 Nt = nullptr;
    uint64_t SecTableOff = 0;
    uint16_t NumSections = 0;
    if (!GetValidatedPe64Headers(HostPtr, ModSize, Nt, SecTableOff, NumSections)) {
        OutSym[0] = '\0';
        return false;
    }

    const auto* Bytes = (const uint8_t*)HostPtr;
    if (Nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
        return true;
    }
    const auto& ExportDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ExportDir.VirtualAddress || ExportDir.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        !IsRangeInModule(ModSize, ExportDir.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY))) {
        snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
        return true;
    }

    const auto* ExportDirHdr = (const IMAGE_EXPORT_DIRECTORY*)(Bytes + ExportDir.VirtualAddress);
    const uint32_t NumNames = ExportDirHdr->NumberOfNames;
    const uint32_t NumFuncs = ExportDirHdr->NumberOfFunctions;
    if (NumNames == 0 || NumFuncs == 0 ||
        !IsRangeInModule(ModSize, ExportDirHdr->AddressOfNames, (uint64_t)NumNames * sizeof(uint32_t)) ||
        !IsRangeInModule(ModSize, ExportDirHdr->AddressOfNameOrdinals, (uint64_t)NumNames * sizeof(uint16_t)) ||
        !IsRangeInModule(ModSize, ExportDirHdr->AddressOfFunctions, (uint64_t)NumFuncs * sizeof(uint32_t))) {
        snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
        return true;
    }

    const auto* Names = (const uint32_t*)(Bytes + ExportDirHdr->AddressOfNames);
    const auto* Ordinals = (const uint16_t*)(Bytes + ExportDirHdr->AddressOfNameOrdinals);
    const auto* Functions = (const uint32_t*)(Bytes + ExportDirHdr->AddressOfFunctions);

    uint32_t BestRva = 0;
    const char* BestName = nullptr;
    for (uint32_t I = 0; I < NumNames; I++) {
        uint16_t Ord = Ordinals[I];
        if (Ord >= NumFuncs) continue;
        uint32_t FuncRva = Functions[Ord];
        uint32_t NameRva = Names[I];
        if (!IsCStringInModule(Bytes, ModSize, NameRva)) continue;
        if (FuncRva == Rva) {
            snprintf(OutSym, SymSize, "%s!%s", ModName, (const char*)(Bytes + NameRva));
            return true;
        }
        if (FuncRva <= Rva && FuncRva > BestRva) {
            BestRva = FuncRva;
            BestName = (const char*)(Bytes + NameRva);
        }
    }

    if (BestName) {
        snprintf(OutSym, SymSize, "%s!%s+0x%x", ModName, BestName, Rva - BestRva);
        return true;
    }

    snprintf(OutSym, SymSize, "%s+0x%x", ModName, Rva);
    return true;
}

uint32_t DiagCenter::ComputePeProbeHint(uint64_t FaultAddr) {
    uint64_t Base = 0, ModSize = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (!ResolveVaToModuleSpan(FaultAddr, Base, ModSize, Rva, ModName, sizeof(ModName))) {
        return PROBE_UNKNOWN;
    }

    uint64_t Offset4k = FaultAddr & 0xFFF;
    uint64_t Offset64k = FaultAddr & 0xFFFF;

    if (Offset4k == 0x00) return PROBE_MZ;
    if (Offset4k == 0x3C) return PROBE_E_LFANEW;

    void* HostPtr = UnicornMem::UcToHost(Base);
    PIMAGE_NT_HEADERS64 Nt = nullptr;
    uint64_t SecTableOff = 0;
    uint16_t NumSections = 0;
    if (GetValidatedPe64Headers(HostPtr, ModSize, Nt, SecTableOff, NumSections)) {
        const auto* Dos = (const IMAGE_DOS_HEADER*)HostPtr;
        const uint64_t NtOff = (uint64_t)(uint32_t)Dos->e_lfanew;
        const uint64_t PeSigAddr = Base + NtOff;
        if (Offset64k <= 0x1000) {
            if (FaultAddr >= PeSigAddr && FaultAddr < PeSigAddr + 4ULL) return PROBE_PE_SIGNATURE;
            if (FaultAddr >= PeSigAddr + 0x28ULL && FaultAddr < PeSigAddr + 0x2CULL) return PROBE_ADDRESS_OF_ENTRY_POINT;
            if (FaultAddr >= PeSigAddr + 0x50ULL && FaultAddr < PeSigAddr + 0x54ULL) return PROBE_SIZE_OF_IMAGE;
            const uint64_t SecTableEnd = Base + SecTableOff + (uint64_t)NumSections * sizeof(IMAGE_SECTION_HEADER);
            if (FaultAddr >= Base + SecTableOff && FaultAddr < SecTableEnd) return PROBE_SECTION_TABLE;
        }
        const uint32_t NumDirs = Nt->OptionalHeader.NumberOfRvaAndSizes;
        auto CheckDir = [&](uint32_t Idx) -> bool {
            if (Idx >= NumDirs) return false;
            const auto& D = Nt->OptionalHeader.DataDirectory[Idx];
            if (!D.VirtualAddress || !D.Size || !IsRangeInModule(ModSize, D.VirtualAddress, D.Size)) return false;
            return Rva >= D.VirtualAddress && Rva < D.VirtualAddress + D.Size;
        };
        if (CheckDir(IMAGE_DIRECTORY_ENTRY_EXPORT)) return PROBE_EXPORT_DIR;
        if (CheckDir(IMAGE_DIRECTORY_ENTRY_IMPORT)) return PROBE_IMPORT_DIR;
        if (CheckDir(IMAGE_DIRECTORY_ENTRY_RESOURCE)) return PROBE_RSRC_DIR;
        if (CheckDir(IMAGE_DIRECTORY_ENTRY_BASERELOC)) return PROBE_RELOC_DIR;
        if (CheckDir(IMAGE_DIRECTORY_ENTRY_TLS)) return PROBE_TLS_DIR;
    }

    if (Rva >= 0x1000 && (Offset4k == 0 || Offset4k == 0x3C || Offset4k == 0x80 || Offset4k == 0x40))
        return PROBE_DOS_HEADER_SCAN;

    return PROBE_UNKNOWN;
}

void DiagCenter::LogFormatted(const char* Prefix, const char* Msg) {
    Logger::Log("%s %s\n", Prefix, Msg);
}

void DiagCenter::RunConsistencyChecks() {
    ConsistencyEvent Ev = {};

    auto Check = [&](DiagSeverity Sev, const char* CheckName, const char* Msg, uint64_t Va1 = 0, uint64_t Va2 = 0, uint32_t Rva1 = 0, uint32_t Rva2 = 0) {
        Ev.Sequence = NextSeq();
        Ev.Severity = Sev;
        strncpy(Ev.CheckName, CheckName, sizeof(Ev.CheckName) - 1);
        strncpy(Ev.Message, Msg, sizeof(Ev.Message) - 1);
        Ev.Va1 = Va1;
        Ev.Va2 = Va2;
        Ev.Rva1 = Rva1;
        Ev.Rva2 = Rva2;
        RecordConsistency(Ev);
    };

    if (KusdBlock == nullptr) {
        Check(SEV_ERROR, "KUSD_Mapped", "KUSER_SHARED_DATA block is not allocated");
    }

    if (HypervisorSharedPageBlock == nullptr) {
        Check(SEV_WARN, "HVSP_Mapped", "Hypervisor shared page block is not allocated");
    }

    {
        bool FoundNtos = false;
        bool FoundDriver = false;
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::RegionsLock);
        for (auto& Region : UnicornEmu::MappedRegions) {
            if (Region.Name.find("Driver") != std::string::npos) FoundDriver = true;
        }
        for (auto& Mod : UnicornEmu::MappedSysMods) {
            std::string NameLower = Mod.Name;
            for (auto& C : NameLower) C = (char)tolower(C);
            if (NameLower.find("ntoskrnl") != std::string::npos) FoundNtos = true;
        }
        if (!FoundNtos) Check(SEV_ERROR, "NTOS_Mapped", "ntoskrnl.exe not found in system modules");
        if (!FoundDriver) Check(SEV_WARN, "Driver_Mapped", "Driver image not found in mapped regions");
    }

    uint32_t CpuidCountSnapshot = 0, HvspCountSnapshot = 0, ModQCountSnapshot = 0;
    uint32_t SehCountSnapshot = 0, RejectSnapshot = 0, AcceptSnapshot = 0;
    bool AnyHvLeaf = false;
    bool HasCpuidHvBit = false;
    {
        std::lock_guard<std::mutex> G(mLock);
        CpuidCountSnapshot = mCpuidCount;
        HvspCountSnapshot = mHvspCount;
        ModQCountSnapshot = mModQueryCount;
        SehCountSnapshot = mSehCount;
        RejectSnapshot = mStackRejectCount;
        AcceptSnapshot = mStackAcceptCount;
        if (mCpuidCount > 0) {
            uint32_t Cnt = (mCpuidCount < CPUID_RING_SIZE) ? mCpuidCount : CPUID_RING_SIZE;
            uint32_t Start = (mCpuidCount < CPUID_RING_SIZE) ? 0 : (mCpuidRingIdx % CPUID_RING_SIZE);
            for (uint32_t I = 0; I < Cnt; I++) {
                uint32_t Idx = (Start + I) % CPUID_RING_SIZE;
                uint32_t Leaf = mCpuidRing[Idx].Leaf;
                if (Leaf >= 0x40000000 && Leaf <= 0x4FFFFFFF) AnyHvLeaf = true;
                if (Leaf == 1 && (mCpuidRing[Idx].PostEcx & (1u << 31))) HasCpuidHvBit = true;
            }
        }
    }

    if (CpuidCountSnapshot > 0) {
        if (AnyHvLeaf && HypervisorSharedPageBlock == nullptr) {
            Check(SEV_WARN, "HV_Consistency", "CPUID HV leaves queried but HV shared page not mapped");
        }
        if (!AnyHvLeaf && HypervisorSharedPageBlock != nullptr) {
            Check(SEV_INFO, "HV_Consistency", "HV shared page mapped but no CPUID HV leaf queries observed");
        }
    }

    if (HvspCountSnapshot > 0 && CpuidCountSnapshot > 0 && !HasCpuidHvBit) {
        Check(SEV_WARN, "HV_Bit_Consistency", "HV shared page read but CPUID.01.ECX hypervisor bit not observed in CPUID events");
    }

    if (ModQCountSnapshot > 0 && SehCountSnapshot > 0) {
        Check(SEV_INFO, "Query_SEH_Correlation", "Module queries and SEH events both observed, driver appears active");
    }

    if (RejectSnapshot > 10 * AcceptSnapshot && RejectSnapshot > 100) {
        Check(SEV_WARN, "Stack_Reject_Ratio", "Stack rejection ratio very high, possible stack corruption or incorrect stack base");
    }

    uint32_t FinalConsistencyCount = 0;
    {
        std::lock_guard<std::mutex> G(mLock);
        FinalConsistencyCount = mConsistencyCount;
    }
    Logger::Log("{GRN}Consistency checks completed: %u checks recorded{RESET}\n", FinalConsistencyCount);
}
