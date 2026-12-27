#include "include/common.h"
#include "mm_virtual.h"
#include "core/process/unicorn_threading.h"
#include "host/config/config.h"
#include <algorithm>
#include <mutex>
#include <unordered_map>

namespace {

struct LockedSectionEntry {
    uint64_t ModuleBaseUc = 0;
    uint64_t SectionVa = 0;
    uint64_t SectionSize = 0;
    int32_t LockCount = 0;
};

std::mutex gPagableMu;
std::unordered_map<uint64_t, LockedSectionEntry> gPagableSections; // SectionHeaderUc -> LockedSectionEntry
std::unordered_map<uint64_t, bool> gEntireDriverPaged;             // ModuleBaseUc -> paged flag

uc_engine* GetActiveMmVerifierEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool TryResolveImageAndSection(
    uint64_t TargetVa,
    uint64_t CandidateBaseUc,
    uint64_t MaxBoundSize,
    uint64_t& OutModuleBaseUc,
    uint64_t& OutSecHdrUc,
    uint64_t& OutSecVa,
    uint64_t& OutSecSize)
{
    if (TargetVa < CandidateBaseUc)
        return false;
    const auto* HostBase = (const uint8_t*)UnicornMem::UcToHost(CandidateBaseUc);
    if (!HostBase)
        return false;

    const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(HostBase);
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || (uint64_t)Dos->e_lfanew > 0x1000ULL)
        return false;

    const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(HostBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    const uint64_t ImgSize = Nt->OptionalHeader.SizeOfImage
        ? (uint64_t)Nt->OptionalHeader.SizeOfImage
        : MaxBoundSize;
    if (ImgSize == 0 || TargetVa >= CandidateBaseUc + ImgSize)
        return false;

    OutModuleBaseUc = CandidateBaseUc;
    const uint64_t Rva = TargetVa - CandidateBaseUc;
    const uint16_t NumSecs = Nt->FileHeader.NumberOfSections;
    const uint64_t SecTableOff =
        (uint64_t)Dos->e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + Nt->FileHeader.SizeOfOptionalHeader;
    if (NumSecs == 0 || NumSecs > 96u || SecTableOff + (uint64_t)NumSecs * sizeof(IMAGE_SECTION_HEADER) > ImgSize) {
        OutSecHdrUc = 1ULL; // Non-pageable sentinel accepted by ntoskrnl!MmLockPagableSectionByHandle
        OutSecVa = CandidateBaseUc;
        OutSecSize = PAGE_ALIGN_UP(ImgSize);
        return true;
    }

    const auto* Secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(HostBase + SecTableOff);
    for (uint16_t I = 0; I < NumSecs; ++I) {
        const uint64_t SecRva = Secs[I].VirtualAddress;
        const uint64_t RawSpan = (std::max<uint64_t>)(Secs[I].Misc.VirtualSize, Secs[I].SizeOfRawData);
        const uint64_t SecSpan = RawSpan ? PAGE_ALIGN_UP(RawSpan) : 0x1000ULL;
        if (Rva >= SecRva && Rva < SecRva + SecSpan) {
            OutSecHdrUc = CandidateBaseUc + SecTableOff + (uint64_t)I * sizeof(IMAGE_SECTION_HEADER);
            OutSecVa = CandidateBaseUc + SecRva;
            OutSecSize = SecSpan;
            return true;
        }
    }

    // Address lies within the module's resident PE header
    OutSecHdrUc = 1ULL;
    OutSecVa = CandidateBaseUc;
    OutSecSize = 0x1000ULL;
    return true;
}

bool LocateModuleSectionForAddress(
    uint64_t Va,
    uint64_t& OutModuleBaseUc,
    uint64_t& OutSecHdrUc,
    uint64_t& OutSecVa,
    uint64_t& OutSecSize)
{
    OutModuleBaseUc = 0;
    OutSecHdrUc = 0;
    OutSecVa = 0;
    OutSecSize = 0;
    if (!Va)
        return false;

    if (TryResolveImageAndSection(
            Va, DRIVER_BASE_UC, KevlarGlobal::LayoutSpans.ImageEndRva,
            OutModuleBaseUc, OutSecHdrUc, OutSecVa, OutSecSize)) {
        return true;
    }

    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            if (TryResolveImageAndSection(
                    Va, Mod.UcBase, Mod.Size,
                    OutModuleBaseUc, OutSecHdrUc, OutSecVa, OutSecSize)) {
                return true;
            }
            OutModuleBaseUc = Mod.UcBase;
            OutSecHdrUc = 1ULL;
            OutSecVa = Mod.UcBase;
            OutSecSize = PAGE_ALIGN_UP(Mod.Size);
            return true;
        }
    }
    return false;
}

} // namespace

PVOID h_MmLockPagableDataSection(PVOID AddressWithinSection) {
    if (!AddressWithinSection)
        return nullptr;

    uint64_t ModBaseUc = 0, SecHdrUc = 0, SecVa = 0, SecSize = 0;
    if (!LocateModuleSectionForAddress((uint64_t)AddressWithinSection, ModBaseUc, SecHdrUc, SecVa, SecSize)) {
        if (!h_MmIsAddressValid(AddressWithinSection))
            return nullptr;
        // Valid non-image resident kernel address (e.g. nonpaged pool): return ntoskrnl non-pageable sentinel (1)
        return (PVOID)1ULL;
    }

    if (SecHdrUc > 1ULL) {
        std::lock_guard<std::mutex> Guard(gPagableMu);
        auto& Ent = gPagableSections[SecHdrUc];
        Ent.ModuleBaseUc = ModBaseUc;
        Ent.SectionVa = SecVa;
        Ent.SectionSize = SecSize;
        Ent.LockCount++;
    }

    Logger::Log("{BLU}\tMmLockPagableDataSection: addr=%p -> handle=0x%llx (mod=0x%llx sec=0x%llx){RESET}\n",
        AddressWithinSection, SecHdrUc, ModBaseUc, SecVa);
    return (PVOID)SecHdrUc;
}

void h_MmLockPagableSectionByHandle(PVOID ImageSectionHandle) {
    const uint64_t HandleUc = (uint64_t)ImageSectionHandle;
    if (HandleUc <= 1ULL)
        return; // Matches ntoskrnl!MmLockPagableSectionByHandle (cmp rcx, 1; je)

    std::lock_guard<std::mutex> Guard(gPagableMu);
    auto It = gPagableSections.find(HandleUc);
    if (It != gPagableSections.end()) {
        It->second.LockCount++;
    } else if (UnicornMem::UcToHost(HandleUc) != nullptr) {
        auto& Ent = gPagableSections[HandleUc];
        Ent.LockCount = 1;
    }
}

void h_MmUnlockPagableImageSection(PVOID ImageSectionHandle) {
    const uint64_t HandleUc = (uint64_t)ImageSectionHandle;
    if (HandleUc <= 1ULL)
        return; // Matches ntoskrnl!MmUnlockPagableImageSection (cmp rcx, 1; je)

    std::lock_guard<std::mutex> Guard(gPagableMu);
    auto It = gPagableSections.find(HandleUc);
    if (It != gPagableSections.end() && It->second.LockCount > 0) {
        It->second.LockCount--;
    }
}

PVOID h_MmPageEntireDriver(PVOID AddressWithinSection) {
    if (!AddressWithinSection)
        return nullptr;

    uint64_t ModBaseUc = 0, SecHdrUc = 0, SecVa = 0, SecSize = 0;
    if (!LocateModuleSectionForAddress((uint64_t)AddressWithinSection, ModBaseUc, SecHdrUc, SecVa, SecSize)) {
        return nullptr;
    }

    {
        std::lock_guard<std::mutex> Guard(gPagableMu);
        gEntireDriverPaged[ModBaseUc] = true;
        for (auto& [HdrUc, Ent] : gPagableSections) {
            (void)HdrUc;
            if (Ent.ModuleBaseUc == ModBaseUc) {
                Ent.LockCount = 0;
            }
        }
    }

    Logger::Log("{BLU}\tMmPageEntireDriver: addr=%p -> base=0x%llx{RESET}\n", AddressWithinSection, ModBaseUc);
    return (PVOID)ModBaseUc;
}

void h_MmResetDriverPaging(PVOID AddressWithinSection) {
    if (!AddressWithinSection)
        return;

    uint64_t ModBaseUc = 0, SecHdrUc = 0, SecVa = 0, SecSize = 0;
    if (!LocateModuleSectionForAddress((uint64_t)AddressWithinSection, ModBaseUc, SecHdrUc, SecVa, SecSize)) {
        return;
    }

    {
        std::lock_guard<std::mutex> Guard(gPagableMu);
        gEntireDriverPaged.erase(ModBaseUc);
    }
    Logger::Log("{BLU}\tMmResetDriverPaging: addr=%p (base=0x%llx){RESET}\n", AddressWithinSection, ModBaseUc);
}

ULONG h_MmIsDriverVerifying(_DRIVER_OBJECT* DriverObject) {
    if (!DriverObject)
        return 0u;
    if (const auto* HostDrv = (const _DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)DriverObject)) {
        if (HostDrv->DriverSection) {
            if (const auto* LdrBytes = (const uint8_t*)UnicornMem::UcToHost((uint64_t)HostDrv->DriverSection)) {
                const uint32_t LdrFlags = *(const uint32_t*)(LdrBytes + 0x68);
                if ((LdrFlags & 0x02000000u /*LDRP_IMAGE_VERIFYING*/) != 0u) {
                    return 1u;
                }
            }
        }
    }
    return 0u;
}

ULONG h_MmIsDriverVerifyingByAddress(PVOID AddressWithinSection) {
    const uint64_t Va = (uint64_t)AddressWithinSection;
    if (!Va)
        return 0u;

    auto CheckLdrEntry = [Va](const KLDR_DATA_TABLE_ENTRY* Ldr, bool& OutMatched) -> ULONG {
        OutMatched = false;
        if (!Ldr || !Ldr->DllBase || !Ldr->SizeOfImage)
            return 0u;
        const uint64_t Base = (uint64_t)Ldr->DllBase;
        if (Va >= Base && Va < Base + (uint64_t)Ldr->SizeOfImage) {
            OutMatched = true;
            return ((Ldr->Flags & 0x02000000u /*LDRP_IMAGE_VERIFYING*/) != 0u) ? 1u : 0u;
        }
        return 0u;
    };

    if (const auto* HostDrv = (const _DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC)) {
        if (HostDrv->DriverSection) {
            bool Matched = false;
            ULONG Res = CheckLdrEntry((const KLDR_DATA_TABLE_ENTRY*)UnicornMem::UcToHost((uint64_t)HostDrv->DriverSection), Matched);
            if (Matched)
                return Res;
        }
    }

    const uint64_t HeadUc = (uint64_t)Environment::PsLoadedModuleList;
    const auto* HeadHost = HeadUc ? (const LIST_ENTRY*)UnicornMem::UcToHost(HeadUc) : nullptr;
    if (HeadHost) {
        uint64_t CurUc = (uint64_t)HeadHost->Flink;
        for (int Steps = 0; CurUc && CurUc != HeadUc && Steps < 256; ++Steps) {
            const auto* Ldr = (const KLDR_DATA_TABLE_ENTRY*)UnicornMem::UcToHost(CurUc);
            if (!Ldr)
                break;
            bool Matched = false;
            ULONG Res = CheckLdrEntry(Ldr, Matched);
            if (Matched)
                return Res;
            CurUc = (uint64_t)Ldr->InLoadOrderLinks.Flink;
        }
    }
    return 0u;
}

NTSTATUS h_MmIsVerifierEnabled(PULONG VerifierFlags) {
    if (!VerifierFlags)
        return STATUS_INVALID_PARAMETER;
    ULONG ZeroFlags = 0u;
    if (auto* HostFlags = (ULONG*)UnicornMem::ResolveGuestToHost((uint64_t)VerifierFlags)) {
        *HostFlags = 0u;
    } else if (auto* Uc = GetActiveMmVerifierEngine()) {
        if (uc_mem_write(Uc, (uint64_t)VerifierFlags, &ZeroFlags, sizeof(ZeroFlags)) != UC_ERR_OK)
            return STATUS_INVALID_PARAMETER;
    } else {
        return STATUS_INVALID_PARAMETER;
    }
    // Matches Windows ntoskrnl!MmIsVerifierEnabled when Driver Verifier is inactive (0xC00000BB STATUS_NOT_SUPPORTED).
    return (NTSTATUS)0xC00000BBL;
}

BOOLEAN h_VfIsVerificationEnabled(ULONG VfObjectType, PVOID Object) {
    (void)VfObjectType;
    (void)Object;
    return FALSE;
}

void MmResetPagableSectionState() {
    std::lock_guard<std::mutex> Guard(gPagableMu);
    gPagableSections.clear();
    gEntireDriverPaged.clear();
}
