#include "include/common.h"
#include "mm_mdl.h"
#include "api/ex/ex_misc.h"
#include "api/nt/nt_memory.h"
#include "core/memory/guest_page_tables.h"
#include <vector>

#define ADDRESS_AND_SIZE_TO_SPAN_PAGES(_Va, _Size) ((ULONG)((((ULONG_PTR)(_Va) & (PAGE_SIZE - 1)) + (_Size) + (PAGE_SIZE - 1)) >> PAGE_SHIFT))

typedef ULONG PFN_COUNT;
typedef ULONG_PTR PFN_NUMBER, *PPFN_NUMBER;
typedef LONG_PTR SPFN_NUMBER, *PSPFN_NUMBER;

#define MDL_MAPPED_TO_SYSTEM_VA      0x0001
#define MDL_PAGES_LOCKED             0x0002
#define MDL_SOURCE_IS_NONPAGED_POOL  0x0004
#define MDL_ALLOCATED_FIXED_SIZE     0x0008
#define MDL_PARTIAL                  0x0010
#define MDL_PARTIAL_HAS_BEEN_MAPPED  0x0020
#define MDL_IO_PAGE_READ             0x0040
#define MDL_WRITE_OPERATION          0x0080
#define MDL_DESCRIBES_AWE            0x0400
#define MDL_IO_SPACE                 0x0800
#define MDL_ALLOCATED_MUST_SUCCEED   0x2000

#define BYTE_OFFSET(Va) ((ULONG)((ULONG_PTR)(Va) & (PAGE_SIZE - 1)))

#define PAGE_ALIGN(Va) ((PVOID)((ULONG_PTR)(Va) & ~(ULONG_PTR)(PAGE_SIZE - 1)))

struct LockedMdlInfo {
    std::vector<void*> PinnedPages;
    uint64_t Size = 0;
    uint64_t MappedVa = 0;
};

static std::unordered_map<uint64_t, LockedMdlInfo> LockedMdls;
static std::unordered_map<uint64_t, uint64_t> UsermodeMappings;
static std::mutex UsermodeMappingLock;

void MmInitializeMdl(PMDL MemoryDescriptorList, PVOID BaseVa, SIZE_T Length) {

    MemoryDescriptorList->Next = (PMDL)NULL;
    MemoryDescriptorList->Size = (USHORT)(sizeof(MDL) + (sizeof(PFN_NUMBER) * ADDRESS_AND_SIZE_TO_SPAN_PAGES(BaseVa, Length)));
    MemoryDescriptorList->MdlFlags = 0;
    MemoryDescriptorList->StartVa = (PVOID)PAGE_ALIGN(BaseVa);
    MemoryDescriptorList->ByteOffset = BYTE_OFFSET(BaseVa);
    MemoryDescriptorList->ByteCount = (ULONG)Length;
}

PMDL NTAPI h_IoAllocateMdl(IN PVOID VirtualAddress, IN ULONG Length, IN BOOLEAN SecondaryBuffer, IN BOOLEAN ChargeQuota, IN _IRP* Irp) {
    PMDL Mdl = NULL, p;
    ULONG Flags = 0;
    ULONG Size;

    if (Length & 0x80000000)
        return NULL;
    Size = ADDRESS_AND_SIZE_TO_SPAN_PAGES(VirtualAddress, Length);
    if (Size > 23) {
        Size *= sizeof(PFN_NUMBER);
        Size += sizeof(MDL);
        if (Size > 0xFFFF)
            return NULL;
    } else {
        Size = (23 * sizeof(PFN_NUMBER)) + sizeof(MDL);
        Flags |= MDL_ALLOCATED_FIXED_SIZE;
    }

    if (!Mdl) {
        uint64_t UcMdl = UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), Size, 'MdlT');
        if (!UcMdl)
            return NULL;
        Mdl = (PMDL)UcMdl;
    }

    auto HostMdl = (PMDL)UnicornMem::UcToHost((uint64_t)Mdl);
    if (HostMdl) {
        MmInitializeMdl(HostMdl, VirtualAddress, Length);
        HostMdl->MdlFlags |= Flags;
    }

    if (Irp) {
        auto HostIrp = UcPtr(Irp);
        if (HostIrp) {
            if (SecondaryBuffer) {
                auto MdlAddr = HostIrp->MdlAddress;
                if (!MdlAddr) {
                    HostIrp->MdlAddress = Mdl;
                } else {
                    auto HostP = UcPtr(MdlAddr);
                    int Guard = 0;
                    while (HostP && HostP->Next && Guard++ < 1024) {
                        MdlAddr = HostP->Next;
                        HostP = UcPtr(MdlAddr);
                    }
                    if (HostP) HostP->Next = Mdl;
                }
            } else {
                HostIrp->MdlAddress = Mdl;
            }
        }
    }

    return Mdl;
}

void h_IoFreeMdl(PMDL Mdl) {
    if (!Mdl) return;
    std::vector<void*> ToUnpin;
    uint64_t UserAlias = 0;
    uint64_t SysAlias = 0;
    {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        auto UIt = UsermodeMappings.find((uint64_t)Mdl);
        if (UIt != UsermodeMappings.end()) {
            UserAlias = UIt->second;
            UsermodeMappings.erase(UIt);
        }
        auto It = LockedMdls.find((uint64_t)Mdl);
        if (It != LockedMdls.end()) {
            SysAlias = It->second.MappedVa;
            ToUnpin = std::move(It->second.PinnedPages);
            LockedMdls.erase(It);
        }
    }
    if (UserAlias) {
        ProcessVmManager::UnmapAlias(UserAlias);
    }
    if (SysAlias && SysAlias != UserAlias) {
        ProcessVmManager::UnmapAlias(SysAlias);
    }
    for (void* Buf : ToUnpin) {
        ProcessVmManager::UnpinHostBuffer(Buf);
    }
    if (auto* HostMdl = UcPtr(Mdl)) {
        HostMdl->Process = nullptr;
    }
    UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)Mdl);
}

void h_MmProbeAndLockPages(PMDL Mdl, uint32_t AccessMode, uint32_t Operation) {
    (void)AccessMode;
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return;
    uint64_t StartPageVa = (uint64_t)HostMdl->StartVa & ~0xFFFULL;
    uint64_t TotalBytes = (uint64_t)HostMdl->ByteOffset + (uint64_t)HostMdl->ByteCount;
    uint64_t SpanSize = PAGE_ALIGN_UP(TotalBytes);
    uint64_t PageCount64 = (TotalBytes + PAGE_SIZE - 1ULL) >> PAGE_SHIFT;
    if (PageCount64 == 0) PageCount64 = 1;
    ULONG MaxPfns = (HostMdl->Size > sizeof(MDL)) ? (ULONG)((HostMdl->Size - sizeof(MDL)) / sizeof(PFN_NUMBER)) : 0;
    ULONG PageCount = (PageCount64 > MaxPfns) ? MaxPfns : (ULONG)PageCount64;
    if (PageCount == 0 && HostMdl->ByteCount > 0) {
        h_ExRaiseAccessViolation();
        return;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint64_t CurProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    const bool NeedsWrite = (Operation == 1u /*IoWriteAccess*/ || Operation == 2u /*IoModifyAccess*/);
    auto PfnArray = (PPFN_NUMBER)(HostMdl + 1);
    std::vector<void*> PinnedPages;
    PinnedPages.reserve(PageCount);

    for (ULONG I = 0; I < PageCount; I++) {
        uint64_t PageVa = StartPageVa + ((uint64_t)I * PAGE_SIZE);
        uint32_t PagePerms = UC_PROT_ALL;
        void* PageHost = ProcessVmManager::ResolveVaForProcessNoSelfRef(CurProcUc, PageVa, PagePerms);
        if (!PageHost) {
            PageHost = UnicornMem::ResolveGuestToHost(PageVa);
            if (PageHost) {
                PagePerms = UnicornMem::GetPageProtection(PageVa, UC_PROT_ALL);
            }
        }
        bool Blocked = !PageHost || GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, PageVa);
        bool BadPerm = (PagePerms == UC_PROT_NONE) || (NeedsWrite && (PagePerms & UC_PROT_WRITE) == 0);
        if (Blocked || BadPerm) {
            for (void* P : PinnedPages) {
                ProcessVmManager::UnpinHostBuffer(P);
            }
            h_ExRaiseAccessViolation();
            return;
        }
        uint64_t Phys = ProcessVmManager::GetPhysicalAddressForHostPtr(PageHost);
        PfnArray[I] = (PFN_NUMBER)(Phys >> PAGE_SHIFT);
        ProcessVmManager::PinHostBuffer(PageHost);
        PinnedPages.push_back(PageHost);
    }

    {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        LockedMdls[(uint64_t)Mdl] = LockedMdlInfo{ std::move(PinnedPages), SpanSize, 0 };
    }
    HostMdl->Process = (_EPROCESS*)CurProcUc;
    HostMdl->MdlFlags |= MDL_PAGES_LOCKED;
}

void h_MmUnlockPages(PMDL Mdl) {
    if (!Mdl) return;
    auto HostMdl = UcPtr(Mdl);
    if (HostMdl) {
        HostMdl->MdlFlags &= ~MDL_PAGES_LOCKED;
        HostMdl->Process = nullptr;
    }
    std::vector<void*> ToUnpin;
    uint64_t UserAlias = 0;
    uint64_t SysAlias = 0;
    {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        auto UIt = UsermodeMappings.find((uint64_t)Mdl);
        if (UIt != UsermodeMappings.end()) {
            UserAlias = UIt->second;
            UsermodeMappings.erase(UIt);
        }
        auto It = LockedMdls.find((uint64_t)Mdl);
        if (It != LockedMdls.end()) {
            SysAlias = It->second.MappedVa;
            ToUnpin = std::move(It->second.PinnedPages);
            LockedMdls.erase(It);
        }
    }
    if (UserAlias) {
        ProcessVmManager::UnmapAlias(UserAlias);
    }
    if (SysAlias && SysAlias != UserAlias) {
        ProcessVmManager::UnmapAlias(SysAlias);
    }
    for (void* Buf : ToUnpin) {
        ProcessVmManager::UnpinHostBuffer(Buf);
    }
}

void h_MmBuildMdlForNonPagedPool(PMDL Mdl) {
    if (!Mdl) return;
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return;
    uint64_t StartPageVa = (uint64_t)HostMdl->StartVa;
    uint64_t KernelVa = StartPageVa + HostMdl->ByteOffset;
    HostMdl->MdlFlags |= (MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA);
    HostMdl->MappedSystemVa = (PVOID)KernelVa;
    if (HostMdl->Size > sizeof(MDL)) {
        uint64_t SpanPages = (PAGE_ALIGN_UP((uint64_t)HostMdl->ByteOffset + HostMdl->ByteCount)) >> 12;
        uint64_t MaxPfns = (HostMdl->Size - sizeof(MDL)) / sizeof(ULONG_PTR);
        uint64_t FillPfns = (SpanPages < MaxPfns) ? SpanPages : MaxPfns;
        auto* PfnArray = reinterpret_cast<ULONG_PTR*>(HostMdl + 1);
        for (uint64_t I = 0; I < FillPfns; ++I) {
            uint64_t PageVa = StartPageVa + (I << 12);
            void* PageHost = ProcessVmManager::ResolveVaToHostPtr(PageVa);
            if (!PageHost) PageHost = UnicornMem::ResolveGuestToHost(PageVa);
            if (PageHost) {
                PfnArray[I] = (ULONG_PTR)(ProcessVmManager::GetPhysicalAddressForHostPtr(PageHost) >> 12);
            }
        }
    }
}

PVOID h_MmMapLockedPagesSpecifyCache(PMDL Mdl, uint32_t AccessMode, uint32_t CacheType, PVOID RequestedAddress, ULONG BugCheckOnFailure, uint32_t Priority) {
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return nullptr;

    uint64_t KernelVa = (uint64_t)HostMdl->StartVa + HostMdl->ByteOffset;
    uint64_t MapSize = PAGE_ALIGN_UP((uint64_t)HostMdl->ByteOffset + HostMdl->ByteCount);
    if (MapSize == 0) MapSize = 0x1000;
    ULONG SpanPages = (ULONG)(MapSize >> PAGE_SHIFT);
    if (SpanPages == 0) SpanPages = 1;
    bool IsUserMode = (AccessMode == 1);

    ULONG AvailPfns = (HostMdl->Size > sizeof(MDL))
        ? (ULONG)((HostMdl->Size - sizeof(MDL)) / sizeof(PFN_NUMBER))
        : 0;
    bool HasPfnArray = (AvailPfns >= SpanPages) &&
        ((HostMdl->MdlFlags & MDL_PAGES_LOCKED) != 0 || HostMdl->StartVa == nullptr);
    if (HasPfnArray) {
        auto* PfnArray = (const PFN_NUMBER*)(HostMdl + 1);
        bool AllNonZeroPfns = true;
        for (ULONG I = 0; I < SpanPages; ++I) {
            if (PfnArray[I] == 0 || PfnArray[I] >= (1ULL << 36)) {
                AllNonZeroPfns = false;
                break;
            }
        }
        if (AllNonZeroPfns) {
            std::vector<void*> PfnHostPages;
            PfnHostPages.reserve(SpanPages);
            bool ResolvedAll = true;
            for (ULONG I = 0; I < SpanPages; ++I) {
                std::vector<void*> Single;
                if (!ProcessVmManager::ResolveOrCreatePhysPages((uint64_t)PfnArray[I] << PAGE_SHIFT, PAGE_SIZE, Single) || Single.empty()) {
                    ResolvedAll = false;
                    break;
                }
                PfnHostPages.push_back(Single[0]);
            }
            void* StartHostPage = HostMdl->StartVa ? ProcessVmManager::ResolveVaToHostPtr((uint64_t)HostMdl->StartVa) : nullptr;
            bool MatchesStartVaContig = (StartHostPage != nullptr && !IsUserMode &&
                ProcessVmManager::ResolveProcessOrAliasVaToHostPtr((uint64_t)HostMdl->StartVa) == nullptr);
            for (ULONG I = 0; MatchesStartVaContig && I < SpanPages; ++I) {
                if (PfnHostPages[I] != (uint8_t*)StartHostPage + ((size_t)I * PAGE_SIZE)) {
                    MatchesStartVaContig = false;
                }
            }
            if (ResolvedAll && !MatchesStartVaContig) {
                uint64_t AliasBase = ProcessVmManager::MapPagesAlias(PfnHostPages, IsUserMode);
                if (AliasBase) {
                    uint64_t MappedRet = AliasBase + HostMdl->ByteOffset;
                    {
                        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
                        if (IsUserMode) {
                            UsermodeMappings[(uint64_t)Mdl] = AliasBase;
                        } else {
                            auto It = LockedMdls.find((uint64_t)Mdl);
                            if (It != LockedMdls.end()) It->second.MappedVa = AliasBase;
                        }
                    }
                    if (!IsUserMode) {
                        HostMdl->MappedSystemVa = (PVOID)MappedRet;
                        HostMdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
                    }
                    if (HostMdl->MdlFlags & MDL_PARTIAL) {
                        HostMdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED;
                    }
                    return (PVOID)MappedRet;
                }
            }
        }
    }

    void* HostBuf = nullptr;
    {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        auto It = LockedMdls.find((uint64_t)Mdl);
        if (It != LockedMdls.end() && !It->second.PinnedPages.empty()) {
            HostBuf = It->second.PinnedPages[0];
        }
    }
    if (!HostBuf) {
        HostBuf = ProcessVmManager::ResolveVaToHostPtr((uint64_t)HostMdl->StartVa);
        if (!HostBuf) {
            HostBuf = ProcessVmManager::ResolveVaToHostPtr(KernelVa);
        }
    }

    if (!HostBuf) {
        Logger::Log("{RED}MmMapLockedPagesSpecifyCache: cannot resolve host ptr for StartVa=0x%llx{RESET}\n", (uint64_t)HostMdl->StartVa);
        return BugCheckOnFailure ? (PVOID)KernelVa : nullptr;
    }

    bool IsProcVm = (ProcessVmManager::ResolveProcessOrAliasVaToHostPtr((uint64_t)HostMdl->StartVa) != nullptr)
        || (ProcessVmManager::ResolveProcessOrAliasVaToHostPtr(KernelVa) != nullptr);
    if (!IsUserMode && !IsProcVm) {
        HostMdl->MappedSystemVa = (PVOID)KernelVa;
        HostMdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
        if (HostMdl->MdlFlags & MDL_PARTIAL) {
            HostMdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED;
        }
        return (PVOID)KernelVa;
    }
    uint64_t AliasBase = ProcessVmManager::MapAlias(HostBuf, MapSize, IsUserMode);
    if (!AliasBase) {
        Logger::Log("{RED}MmMapLockedPagesSpecifyCache: MapAlias failed (AccessMode=%u){RESET}\n", AccessMode);
        return BugCheckOnFailure ? (PVOID)KernelVa : nullptr;
    }

    uint64_t MappedRet = AliasBase + HostMdl->ByteOffset;
    {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        if (IsUserMode) {
            UsermodeMappings[(uint64_t)Mdl] = AliasBase;
        } else {
            auto It = LockedMdls.find((uint64_t)Mdl);
            if (It != LockedMdls.end()) {
                It->second.MappedVa = AliasBase;
            }
        }
    }

    Logger::Log("{GRN}MmMapLockedPagesSpecifyCache: mode=%u mdl=0x%llx (StartVa=0x%llx) -> alias=0x%llx (size=0x%llx){RESET}\n",
        AccessMode, (uint64_t)Mdl, (uint64_t)HostMdl->StartVa, MappedRet, MapSize);

    if (!IsUserMode) {
        HostMdl->MappedSystemVa = (PVOID)MappedRet;
        HostMdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
    }
    if (HostMdl->MdlFlags & MDL_PARTIAL) {
        HostMdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED;
    }
    return (PVOID)MappedRet;
}

void h_MmUnmapLockedPages(PVOID BaseAddress, PMDL Mdl) {
    uint64_t Addr = (uint64_t)BaseAddress;
    uint64_t AliasBase = Addr & ~0xFFFULL;
    bool WasSystemAlias = false;
    if (Mdl) {
        std::lock_guard<std::mutex> Guard(UsermodeMappingLock);
        auto UIt = UsermodeMappings.find((uint64_t)Mdl);
        if (UIt != UsermodeMappings.end() && UIt->second == (Addr & ~0xFFFULL)) {
            UsermodeMappings.erase(UIt);
        } else {
            auto It = LockedMdls.find((uint64_t)Mdl);
            if (It != LockedMdls.end() && It->second.MappedVa) {
                AliasBase = It->second.MappedVa;
                It->second.MappedVa = 0;
                WasSystemAlias = true;
            }
        }
        if (auto* HostMdl = UcPtr(Mdl)) {
            if (WasSystemAlias || (HostMdl->MappedSystemVa && (uint64_t)HostMdl->MappedSystemVa == Addr)) {
                HostMdl->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
                HostMdl->MappedSystemVa = nullptr;
            }
        }
    }
    ProcessVmManager::UnmapAlias(AliasBase);
    Logger::Log("{GRN}MmUnmapLockedPages: unmapped alias 0x%llx (arg=0x%llx){RESET}\n", AliasBase, Addr);
}

PVOID h_MmGetSystemAddressForMdlSafe(PMDL Mdl, ULONG Priority) {
    if (!Mdl) return nullptr;
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return nullptr;
    if ((HostMdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) && HostMdl->MappedSystemVa)
        return HostMdl->MappedSystemVa;
    return h_MmMapLockedPagesSpecifyCache(Mdl, 0 /*KernelMode*/, 1 /*MmCached*/, nullptr, 0 /*BugCheckOnFailure*/, Priority);
}

SIZE_T h_MmSizeOfMdl(PVOID Base, SIZE_T Length) {
    return sizeof(MDL) + (sizeof(PFN_NUMBER) * ADDRESS_AND_SIZE_TO_SPAN_PAGES(Base, Length));
}

NTSTATUS h_MmProtectMdlSystemAddress(PMDL MemoryDescriptorList, ULONG NewProtect) {
    if (!MemoryDescriptorList) return STATUS_INVALID_PARAMETER;
    auto HostMdl = UcPtr(MemoryDescriptorList);
    if (!HostMdl) return STATUS_INVALID_PARAMETER;
    if ((HostMdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL)) == 0)
        return STATUS_INVALID_PARAMETER;

    uint32_t Perms = 0;
    switch (NewProtect & 0xFFu) {
    case PAGE_NOACCESS:          Perms = UC_PROT_NONE; break;
    case PAGE_READONLY:          Perms = UC_PROT_READ; break;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:         Perms = UC_PROT_READ | UC_PROT_WRITE; break;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:      Perms = UC_PROT_READ | UC_PROT_EXEC; break;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY: Perms = UC_PROT_ALL; break;
    default:                     return (NTSTATUS)0xC0000045L; // STATUS_INVALID_PAGE_PROTECTION
    }

    uint64_t TargetVa = HostMdl->MappedSystemVa ? (uint64_t)HostMdl->MappedSystemVa : ((uint64_t)HostMdl->StartVa + HostMdl->ByteOffset);
    if (!TargetVa)
        return STATUS_INVALID_PARAMETER;

    uint64_t PageBase = TargetVa & ~0xFFFULL;
    uint64_t SpanSize = PAGE_ALIGN_UP((uint64_t)HostMdl->ByteOffset + (uint64_t)HostMdl->ByteCount);
    if (SpanSize == 0) SpanSize = 0x1000;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    UnicornMem::SetPageProtection(Uc, PageBase, SpanSize, Perms);
    return STATUS_SUCCESS;
}

PMDL h_MmAllocatePagesForMdl(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes) {
    return h_MmAllocatePagesForMdlEx(LowAddress, HighAddress, SkipBytes, TotalBytes, 0, 0);
}

PMDL h_MmAllocateNodePagesForMdlEx(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes, uint32_t CacheType, uint32_t IdealNode, ULONG Flags) {
    (void)IdealNode;
    return h_MmAllocatePagesForMdlEx(LowAddress, HighAddress, SkipBytes, TotalBytes, CacheType, Flags);
}

PMDL h_MmAllocatePagesForMdlEx(uint64_t LowAddress, uint64_t HighAddress, uint64_t SkipBytes, SIZE_T TotalBytes, uint32_t CacheType, ULONG Flags) {
    Logger::Log("{BLU}MmAllocatePagesForMdlEx: Low=0x%llx High=0x%llx Skip=0x%llx Size=0x%llx Cache=%u Flags=0x%x{RESET}\n",
        LowAddress, HighAddress, SkipBytes, TotalBytes, CacheType, Flags);

    if (TotalBytes == 0)
        return NULL;

    uint64_t PageCount64 = (TotalBytes + PAGE_SIZE - 1ULL) >> PAGE_SHIFT;
    if (PageCount64 == 0) PageCount64 = 1;
    uint64_t MdlSize64 = sizeof(MDL) + (PageCount64 * sizeof(PFN_NUMBER));
    if (MdlSize64 > 0xFFFFULL) {
        return NULL;
    }
    ULONG PageCount = (ULONG)PageCount64;
    ULONG MdlSize = (ULONG)MdlSize64;

    uint64_t PagePoolAddr = UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), TotalBytes, 'MdPg');
    if (!PagePoolAddr) {
        Logger::Log("{RED}MmAllocatePagesForMdlEx: page allocation failed{RESET}\n");
        return NULL;
    }

    uint64_t UcMdl = UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), MdlSize, 'MdlA');
    if (!UcMdl) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), PagePoolAddr);
        Logger::Log("{RED}MmAllocatePagesForMdlEx: MDL allocation failed{RESET}\n");
        return NULL;
    }

    auto HostMdl = (PMDL)UnicornMem::UcToHost(UcMdl);
    if (!HostMdl) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), PagePoolAddr);
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), UcMdl);
        return NULL;
    }

    MmInitializeMdl(HostMdl, (PVOID)PagePoolAddr, TotalBytes);
    HostMdl->MdlFlags |= (MDL_PAGES_LOCKED | MDL_MAPPED_TO_SYSTEM_VA);
    HostMdl->MappedSystemVa = (PVOID)PagePoolAddr;

    auto PfnArray = (PPFN_NUMBER)(HostMdl + 1);
    uint64_t BasePageAddr = (uint64_t)PAGE_ALIGN((PVOID)PagePoolAddr);
    void* HostBase = UnicornMem::UcToHost(BasePageAddr);
    uint64_t RegBasePa = HostBase
        ? ProcessVmManager::RegisterContiguousHostRange(
            HostBase, (uint64_t)PageCount * PAGE_SIZE, LowAddress, HighAddress ? HighAddress : ~0ULL)
        : 0ULL;
    if (!RegBasePa) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), PagePoolAddr);
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), UcMdl);
        return NULL;
    }
    for (ULONG I = 0; I < PageCount; I++) {
        uint64_t PhysAddr = HostBase
            ? ProcessVmManager::GetPhysicalAddressForHostPtr((uint8_t*)HostBase + ((size_t)I * PAGE_SIZE))
            : 0ULL;
        PfnArray[I] = (PFN_NUMBER)(PhysAddr >> PAGE_SHIFT);
    }

    Logger::Log("{GRN}MmAllocatePagesForMdlEx: MDL=0x%llx StartVa=0x%llx ByteCount=0x%x Pages=%u{RESET}\n",
        UcMdl, (uint64_t)HostMdl->StartVa, HostMdl->ByteCount, PageCount);

    return (PMDL)UcMdl;
}

void h_MmFreePagesFromMdl(PMDL Mdl) {
    auto HostMdl = UcPtr(Mdl);
    if (!HostMdl) return;

    uint64_t PageAddr = (uint64_t)HostMdl->StartVa;
    Logger::Log("{BLU}MmFreePagesFromMdl: MDL=0x%llx StartVa=0x%llx ByteCount=0x%x{RESET}\n",
        (uint64_t)Mdl, PageAddr, HostMdl->ByteCount);

    if (PageAddr) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), PageAddr);
    }

    HostMdl->MdlFlags &= ~MDL_PAGES_LOCKED;
    HostMdl->StartVa = NULL;
    HostMdl->MappedSystemVa = NULL;
    HostMdl->ByteCount = 0;
}
