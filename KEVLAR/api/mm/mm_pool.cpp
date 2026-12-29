#include "include/common.h"
#include "mm_pool.h"
#include "mm_virtual.h"
#include "api/nt/nt_memory.h"
#include "core/memory/guest_page_tables.h"
#include <atomic>

void* hM_AllocPool(uint32_t pooltype, size_t size);

RamRange myRam[9] = { { 0x1000, 0x57000 }, { 0x59000, 0x46000 }, { 0x100000, 0xb81b9000 }, { 0xb82f1000, 0x3b0000 }, { 0xb86a3000, 0xcc58000 },
    { 0xc6b99000, 0xfd000 }, { 0xc7ba2000, 0x5e000 }, { 0x100000000, 0x337000000 }, { 0, 0 } };

uint64_t AllocatedContiguous = 0;

uint32_t GetSimulatedPhysicalPageCount() {
    uint64_t TotalPages = 0;
    for (const auto& Range : myRam) {
        if (Range.size == 0) break;
        TotalPages += (Range.size >> 12);
    }
    return (uint32_t)TotalPages;
}

RamRange* h_MmGetPhysicalMemoryRanges() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t UcRanges = UnicornMem::AllocatePoolWithTag(Uc, sizeof(myRam), 'PmRg');
    if (UcRanges) {
        if (void* HostRanges = UnicornMem::UcToHost(UcRanges)) {
            memcpy(HostRanges, myRam, sizeof(myRam));
            return (RamRange*)UcRanges;
        }
    }
    return nullptr;
}

PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType) {
    Logger::Log("{BLU}\tLowest : %llx - Highest : %llx - Boundary : %llx - Cache Type : %d - Size : %08x{RESET}\n", LowestAcceptableAddress, HighestAcceptableAddress,
        BoundaryAddressMultiple, CacheType, NumberOfBytes);
    if (NumberOfBytes == 0 || (HighestAcceptableAddress != 0 && LowestAcceptableAddress > HighestAcceptableAddress)) {
        return nullptr;
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t UcAddr = UnicornMem::AllocatePoolWithTag(Uc, NumberOfBytes, 'gtnC');
    if (!UcAddr) return nullptr;
    void* HostPtr = UnicornMem::UcToHost(UcAddr);
    uint64_t RegPa = HostPtr
        ? ProcessVmManager::RegisterContiguousHostRange(
            HostPtr, NumberOfBytes, (uint64_t)LowestAcceptableAddress,
            HighestAcceptableAddress ? (uint64_t)HighestAcceptableAddress : ~0ULL,
            (uint64_t)BoundaryAddressMultiple)
        : 0ULL;
    if (!RegPa) {
        UnicornMem::FreePool(Uc, UcAddr);
        return nullptr;
    }
    AllocatedContiguous = UcAddr;
    return (PVOID)UcAddr;
}

PVOID h_MmAllocateContiguousMemory(SIZE_T NumberOfBytes, uintptr_t HighestAcceptableAddress) {
    return h_MmAllocateContiguousMemorySpecifyCache(NumberOfBytes, 0, HighestAcceptableAddress, 0, 1 /*MmCached*/);
}

PVOID h_MmAllocateContiguousMemorySpecifyCacheNode(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress,
    uintptr_t BoundaryAddressMultiple, uint32_t CacheType, uint32_t PreferredNode) {
    (void)PreferredNode;
    return h_MmAllocateContiguousMemorySpecifyCache(NumberOfBytes, LowestAcceptableAddress, HighestAcceptableAddress, BoundaryAddressMultiple, CacheType);
}

unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress) {
    static std::atomic<uint64_t> PhysLogCount{0};
    const bool VerbosePhysLog = (PhysLogCount.fetch_add(1) < 16 || UnicornEmu::DiagnosticHooksEnabled);
    if (VerbosePhysLog) {
        Logger::Log("{BLU}\tGetting Physical address for %llx{RESET}\n", BaseAddress);
    }

    const uint64_t CanonVa = (uint64_t)(((int64_t)(BaseAddress << 16)) >> 16);
    if (!h_MmIsAddressValid((PVOID)CanonVa)) {
        if (VerbosePhysLog) {
            Logger::Log("{GRY}\tReturn : 0 (invalid VA){RESET}\n");
        }
        return 0;
    }

    uint64_t PageVa = CanonVa & ~0xFFFULL;
    uint64_t ByteOff = CanonVa & 0xFFFULL;
    void* HostPagePtr = nullptr;
    if (GuestPageTables::IsSelfRefVa(PageVa)) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        HostPagePtr = GuestPageTables::ResolveSelfRefVa(Uc, PageVa);
    } else if (GuestPageTables::IsPfnDatabaseVa(PageVa)) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        HostPagePtr = GuestPageTables::ResolvePfnDatabaseVa(Uc, PageVa);
    }
    if (!HostPagePtr) {
        HostPagePtr = ProcessVmManager::ResolveVaToHostPtr(PageVa);
    }
    if (!HostPagePtr) {
        HostPagePtr = ProcessVmManager::ResolveVaToHostPtr(CanonVa);
        if (HostPagePtr) {
            HostPagePtr = (void*)((uintptr_t)HostPagePtr & ~0xFFFULL);
        }
    }
    if (!HostPagePtr) {
        if (VerbosePhysLog) {
            Logger::Log("{GRY}\tReturn : 0 (unbacked VA){RESET}\n");
        }
        return 0;
    }

    uint64_t PhysBase = ProcessVmManager::GetPhysicalAddressForHostPtr(HostPagePtr) & ~0xFFFULL;
    uint64_t Ret = PhysBase ? (PhysBase + ByteOff) : 0ULL;
    if (VerbosePhysLog) {
        Logger::Log("{GRY}\tReturn : %llx{RESET}\n", Ret);
    }
    return Ret;
}

PVOID k_MmMapIoSpaceEx(
    uint64_t PhysicalAddress,
    SIZE_T   NumberOfBytes,
    ULONG    Protect
) {
    static std::atomic<uint64_t> MapLogCount{0};
    const bool VerboseMapLog = (MapLogCount.fetch_add(1) < 16 || UnicornEmu::DiagnosticHooksEnabled);
    if (NumberOfBytes == 0 || NumberOfBytes > 0x10000000ULL || PhysicalAddress >= (1ULL << 48)) {
        return nullptr;
    }
    if (PhysicalAddress == 0xfee00000ULL) {
        return nullptr;
    }

    uint64_t PagePa = PhysicalAddress & ~0xFFFULL;
    uint64_t PageOff = PhysicalAddress & 0xFFFULL;
    uint64_t SpanBytes = PAGE_ALIGN_UP(PageOff + (uint64_t)NumberOfBytes);
    uint32_t UcPerms = Protect ? NtProtectToUcPerms(Protect) : (UC_PROT_READ | UC_PROT_WRITE);
    if (UcPerms == UC_PROT_NONE && (Protect & 0xFF) != PAGE_NOACCESS) {
        UcPerms = UC_PROT_READ | UC_PROT_WRITE;
    }

    std::vector<void*> HostPages;
    if (!ProcessVmManager::ResolveOrCreatePhysPages(PagePa, SpanBytes, HostPages) || HostPages.empty()) {
        return nullptr;
    }

    uint64_t Alias = ProcessVmManager::MapPagesAlias(HostPages, false, UcPerms);
    if (!Alias) {
        return nullptr;
    }

    uint64_t RetVa = Alias + PageOff;
    if (VerboseMapLog) {
        Logger::Log("{GRN}\tMmMapIoSpaceEx: PA=0x%llx size=0x%llx prot=0x%x -> VA 0x%llx{RESET}\n",
            PhysicalAddress, (uint64_t)NumberOfBytes, Protect, RetVa);
    }
    return (PVOID)RetVa;
}

PVOID h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t CacheType) {
    (void)CacheType;
    return k_MmMapIoSpaceEx(PhysicalAddress, NumberOfBytes, PAGE_READWRITE);
}

void h_MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes) {
    static std::atomic<uint64_t> UnmapLogCount{0};
    if (UnmapLogCount.fetch_add(1) < 16 || UnicornEmu::DiagnosticHooksEnabled) {
        Logger::Log("{BLU}\tMmUnmapIoSpace: base=%p size=0x%llx{RESET}\n", BaseAddress, (uint64_t)NumberOfBytes);
    }
    ProcessVmManager::UnmapAlias((uint64_t)BaseAddress);
}
