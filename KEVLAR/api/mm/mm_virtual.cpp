#include "include/common.h"
#include "mm_virtual.h"
#include "api/nt/nt_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exec/whp_backend.h"
#include "host/config/kevlar_telemetry.h"
#include <PEMapper/pefile.h>
#include <cctype>
#include <unordered_map>
#include <mutex>
#include <vector>

#define MM_COPY_MEMORY_PHYSICAL             0x1
#define MM_COPY_MEMORY_VIRTUAL              0x2
#ifndef STATUS_INVALID_ADDRESS
#define STATUS_INVALID_ADDRESS              ((NTSTATUS)0xC0000141L)
#endif

BOOLEAN h_MmIsAddressValid(PVOID VirtualAddress) {
    uint64_t Va = (uint64_t)VirtualAddress;
    if (Va < 0x10000ULL)
        return FALSE;
    // Validate canonical 48-bit x64 virtual address (bits 63..47 all 0 or all 1)
    int64_t SignedVa = (int64_t)Va;
    int64_t TopBits = SignedVa >> 47;
    if (TopBits != 0 && TopBits != -1)
        return FALSE;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    bool BlockedByPte = false;
    if (GuestPageTables::ResolveEnginePteOverrideHostPtr(Uc, Va, BlockedByPte) != nullptr)
        return TRUE;
    if (BlockedByPte || GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Va))
        return FALSE;

    if (GuestPageTables::IsSelfRefVa(Va))
        return GuestPageTables::ResolveSelfRefVa(Uc, Va) != nullptr ? TRUE : FALSE;
    if (GuestPageTables::IsPfnDatabaseVa(Va))
        return GuestPageTables::ResolvePfnDatabaseVa(Uc, Va) != nullptr ? TRUE : FALSE;

    if (UnicornMem::IsTracked(Va))
        return TRUE;
    if (ProcessVmManager::ResolveVaToHostPtr(Va) != nullptr)
        return TRUE;

    uint8_t Probe = 0;
    if (Uc && uc_mem_read(Uc, Va, &Probe, 1) == UC_ERR_OK)
        return TRUE;

    return FALSE;
}

NTSTATUS h_MmCopyMemory(
    PVOID           TargetAddress,
    MM_COPY_ADDRESS SourceAddress,
    SIZE_T          NumberOfBytes,
    ULONG           Flags,
    PSIZE_T         NumberOfBytesTransferred
){
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc)
        Uc = UnicornEmu::PrimaryEngine;

    auto WriteXfer = [&](SIZE_T Val) {
        if (!NumberOfBytesTransferred) return;
        if (auto* HostXfer = (PSIZE_T)UnicornMem::UcToHost((uint64_t)NumberOfBytesTransferred)) {
            *HostXfer = Val;
        } else if (Uc) {
            uint64_t V = (uint64_t)Val;
            uc_mem_write(Uc, (uint64_t)NumberOfBytesTransferred, &V, sizeof(V));
        }
    };

    uint64_t DstVa = (uint64_t)TargetAddress;

    auto WriteDstBuffer = [&](const std::vector<uint8_t>& Data) -> bool {
        if (auto* HostDst = (uint8_t*)UnicornMem::UcToHost(DstVa)) {
            if ((uint8_t*)UnicornMem::UcToHost(DstVa + Data.size() - 1) == HostDst + Data.size() - 1) {
                memcpy(HostDst, Data.data(), Data.size());
                return true;
            }
            if (Uc && uc_mem_write(Uc, DstVa, Data.data(), Data.size()) == UC_ERR_OK) {
                return true;
            }
            return false;
        }
        if (Uc && uc_mem_write(Uc, DstVa, Data.data(), Data.size()) == UC_ERR_OK) {
            return true;
        }
        return false;
    };

    auto FinishMmCopy = [&](bool IsPhys, uint64_t Src, SIZE_T Xfer, NTSTATUS St) -> NTSTATUS {
        WriteXfer(Xfer);
        KevlarTelemetry::RecordMmCopyMemory(IsPhys, Src, DstVa, (uint64_t)NumberOfBytes, (uint64_t)Xfer, (uint32_t)St, KevlarCurrentCallerRva());
        return St;
    };

    if (Flags != MM_COPY_MEMORY_PHYSICAL && Flags != MM_COPY_MEMORY_VIRTUAL) {
        return FinishMmCopy(false, (uint64_t)SourceAddress.VirtualAddress, 0, STATUS_INVALID_PARAMETER);
    }

    if (Flags == MM_COPY_MEMORY_PHYSICAL) {
        uint64_t PhysAddr = (uint64_t)SourceAddress.PhysicalAddress;
        Logger::Log("{BLU}\tMmCopyMemory(PHYS): %zu bytes phys=%llx -> %p{RESET}\n",
            NumberOfBytes, PhysAddr, TargetAddress);
        if (NumberOfBytes == 0) {
            return FinishMmCopy(true, PhysAddr, 0, STATUS_SUCCESS);
        }
        if (PhysAddr >= (1ULL << 48)) {
            return FinishMmCopy(true, PhysAddr, 0, STATUS_INVALID_ADDRESS);
        }
        std::vector<uint8_t> Tmp(NumberOfBytes, 0);
        SIZE_T ValidCopied = 0;
        while (ValidCopied < NumberOfBytes) {
            uint64_t CurPa = PhysAddr + ValidCopied;
            SIZE_T PageRem = (SIZE_T)(0x1000ULL - (CurPa & 0xFFFULL));
            SIZE_T Chunk = (NumberOfBytes - ValidCopied < PageRem) ? (NumberOfBytes - ValidCopied) : PageRem;
            if (const auto* HostBytes = (const uint8_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(CurPa)) {
                memcpy(Tmp.data() + ValidCopied, HostBytes, Chunk);
                ValidCopied += Chunk;
            } else if (ProcessVmManager::IsPhysicalAddressInRam(CurPa) &&
                       ProcessVmManager::IsPhysicalAddressInRam(CurPa + Chunk - 1ULL)) {
                ValidCopied += Chunk;
            } else {
                for (SIZE_T B = 0; B < Chunk; ++B) {
                    uint64_t BytePa = CurPa + B;
                    if (const auto* Hb = (const uint8_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(BytePa)) {
                        Tmp[ValidCopied++] = *Hb;
                    } else if (ProcessVmManager::IsPhysicalAddressInRam(BytePa)) {
                        Tmp[ValidCopied++] = 0;
                    } else {
                        if (ValidCopied > 0) {
                            std::vector<uint8_t> Partial(Tmp.begin(), Tmp.begin() + ValidCopied);
                            WriteDstBuffer(Partial);
                        }
                        return FinishMmCopy(true, PhysAddr, ValidCopied, STATUS_INVALID_ADDRESS);
                    }
                }
            }
        }
        if (!WriteDstBuffer(Tmp)) {
            return FinishMmCopy(true, PhysAddr, 0, STATUS_INVALID_ADDRESS);
        }
        return FinishMmCopy(true, PhysAddr, NumberOfBytes, STATUS_SUCCESS);
    }

    uint64_t SrcVa = (uint64_t)SourceAddress.VirtualAddress;
    Logger::Log("{BLU}\tMmCopyMemory(VIRT): %zu bytes %llx -> %llx{RESET}\n", NumberOfBytes, SrcVa, DstVa);

    if (NumberOfBytes == 0) {
        return FinishMmCopy(false, SrcVa, 0, STATUS_SUCCESS);
    }

    std::vector<uint8_t> Tmp(NumberOfBytes, 0);
    bool ReadOk = false;
    if (auto* HostSrc = (const uint8_t*)UnicornMem::UcToHost(SrcVa)) {
        // Verify tail is also tracked in same or mapped region via uc_mem_read when available
        if (Uc && uc_mem_read(Uc, SrcVa, Tmp.data(), NumberOfBytes) == UC_ERR_OK) {
            ReadOk = true;
        } else if ((const uint8_t*)UnicornMem::UcToHost(SrcVa + NumberOfBytes - 1) == HostSrc + NumberOfBytes - 1) {
            memcpy(Tmp.data(), HostSrc, NumberOfBytes);
            ReadOk = true;
        }
    } else if (Uc && uc_mem_read(Uc, SrcVa, Tmp.data(), NumberOfBytes) == UC_ERR_OK) {
        ReadOk = true;
    }

    if (!ReadOk) {
        Logger::Log("{YEL}\tMmCopyMemory(VIRT): unreadable source %llx (%zu B) -> STATUS_INVALID_ADDRESS{RESET}\n", SrcVa, NumberOfBytes);
        return FinishMmCopy(false, SrcVa, 0, STATUS_INVALID_ADDRESS);
    }

    if (!WriteDstBuffer(Tmp)) {
        return FinishMmCopy(false, SrcVa, 0, STATUS_INVALID_ADDRESS);
    }

    return FinishMmCopy(false, SrcVa, NumberOfBytes, STATUS_SUCCESS);
}

PVOID h_MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName) {
    if (!SystemRoutineName)
        return nullptr;

    char CStr[512] = { 0 };
    auto HostName = SystemRoutineName ? UcPtr(SystemRoutineName) : nullptr;
    if (!HostName || !HostName->Buffer || HostName->Length == 0)
        return nullptr;

    auto WStr = UcPtr(HostName->Buffer);
    if (!WStr)
        return nullptr;

    size_t MaxWChars = HostName->Length / sizeof(wchar_t);
    if (MaxWChars >= sizeof(CStr)) MaxWChars = sizeof(CStr) - 1;
    size_t OutIdx = 0;
    for (size_t I = 0; I < MaxWChars && WStr[I] != L'\0'; I++) {
        if ((uint16_t)WStr[I] >= 0x80u)
            return nullptr;
        CStr[OutIdx++] = (char)WStr[I];
    }
    CStr[OutIdx] = '\0';
    if (OutIdx == 0)
        return nullptr;
    Logger::Log("{CYN}\tMmGetSystemRoutineAddress: %s{RESET}\n", CStr);
    uint64_t CallerRva = 0;
    if (auto Uc = UnicornThread::GetCurrentEngine()) {
        uint64_t Rsp = 0, RetRip = 0;
        if (uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) == UC_ERR_OK && uc_mem_read(Uc, Rsp, &RetRip, 8) == UC_ERR_OK) {
            if (RetRip >= DRIVER_BASE_UC && RetRip < DRIVER_BASE_UC + 0x10000000ULL)
                CallerRva = RetRip - DRIVER_BASE_UC;
        }
    }

    {
        std::shared_lock<std::shared_mutex> Guard(Provider::ProviderLock);
        if (Provider::function_providers.contains(CStr)) {
            PVOID Func = Provider::function_providers[CStr];
            Guard.unlock();
            uint64_t Sentinel = UnicornEmu::AllocateSentinel(CStr, Func);
            KevlarTelemetry::RecordApi(CStr, CallerRva, false);
            Logger::Log("{GRN}\t-> sentinel 0x%llx{RESET}\n", Sentinel);
            return (PVOID)Sentinel;
        }

        if (Provider::data_providers.contains(CStr)) {
            auto UcAddr = Provider::data_providers[CStr];
            KevlarTelemetry::RecordApi(CStr, CallerRva, false);
            Logger::Log("{GRN}\t-> data export 0x%llx{RESET}\n", (uint64_t)UcAddr);
            return UcAddr;
        }

        if (Provider::passthrough_provider_cache.contains(CStr)) {
            PVOID Func = Provider::passthrough_provider_cache[CStr];
            Guard.unlock();
            uint64_t Sentinel = UnicornEmu::AllocateSentinel(CStr, Func, true);
            KevlarTelemetry::RecordApi(CStr, CallerRva, false);
            Logger::Log("{GRN}\t-> passthrough sentinel 0x%llx{RESET}\n", Sentinel);
            return (PVOID)Sentinel;
        }
    }

    auto NtdllAddr = Provider::IsSafeNtdllPassthrough(CStr)
        ? (PVOID)GetProcAddress(GetModuleHandleA("ntdll.dll"), CStr)
        : nullptr;
    if (NtdllAddr) {
        uint64_t Sentinel = UnicornEmu::AllocateSentinel(CStr, NtdllAddr, true);
        {
            std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
            Provider::passthrough_provider_cache.insert(std::pair(CStr, NtdllAddr));
        }
        KevlarTelemetry::RecordApi(CStr, CallerRva, false);
        Logger::Log("{GRN}\t-> ntdll passthrough sentinel 0x%llx{RESET}\n", Sentinel);
        return (PVOID)Sentinel;
    }

    bool ExistsInNtosOrHal = false;
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        std::string LowerName = Mod.Name;
        for (char& Ch : LowerName) Ch = (char)std::tolower((unsigned char)Ch);
        if ((LowerName.find("ntoskrnl") != std::string::npos || LowerName.find("hal") != std::string::npos) &&
            Mod.Pe && Mod.Pe->GetExport(std::string(CStr)) != 0) {
            ExistsInNtosOrHal = true;
            break;
        }
    }

    if (!ExistsInNtosOrHal) {
        Logger::Log("{GRY}\t-> '%s' is not exported by ntoskrnl.exe/hal.dll -> NULL{RESET}\n", CStr);
        return nullptr;
    }

    Logger::Log("{YEL}\t-> exported by ntoskrnl/hal, auto-stubbing as generic sentinel{RESET}\n");
    KevlarTelemetry::RecordApi(CStr, CallerRva, true);
    static std::unordered_map<std::string, PVOID> AutoStubs;
    static std::mutex AutoStubLock;
    {
        std::lock_guard<std::mutex> AsGuard(AutoStubLock);
        if (!AutoStubs.contains(CStr)) {
            AutoStubs[CStr] = (PVOID)[](uint64_t A1, uint64_t A2, uint64_t A3, uint64_t A4) -> uint64_t {
                Logger::Log("{YEL}\t[AUTO-STUB] unimplemented function called! a1=%llx a2=%llx a3=%llx a4=%llx{RESET}\n", A1, A2, A3, A4);
                return 0;
            };
        }
        PVOID StubFunc = AutoStubs[CStr];
        {
            std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
            Provider::function_providers[CStr] = StubFunc;
        }
        uint64_t Sentinel = UnicornEmu::AllocateSentinel(CStr, StubFunc);
        Logger::Log("{YEL}\t-> auto-stub sentinel 0x%llx{RESET}\n", Sentinel);
        return (PVOID)Sentinel;
    }
}

NTSTATUS h_MmUnmapViewOfSection(void* Process, void* BaseAddress) {
    Logger::Log("{BLU}\tMmUnmapViewOfSection: process=%p base=%p{RESET}\n", Process, BaseAddress);
    if (SectionHandleManager::UnmapSectionView((uint64_t)BaseAddress, (uint64_t)Process)) {
        return STATUS_SUCCESS;
    }
    if (BaseAddress && UnicornMem::IsTracked((uint64_t)BaseAddress)) {
        if ((uint64_t)BaseAddress < 0x7FFFFFFEFFFFULL) {
            UnicornMem::FreeUsermode(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress);
        } else {
            UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress);
        }
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0xC0000019L; // STATUS_NOT_MAPPED_VIEW
}

NTSTATUS h_MmMapViewOfSection(
    PVOID SectionToMap, PVOID Process, PVOID* CapturedBase, ULONG_PTR ZeroBits,
    SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T CapturedViewSize,
    uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect)
{
    (void)Process; (void)ZeroBits; (void)InheritDisposition; (void)AllocationType;
    if (!SectionToMap)
        return STATUS_INVALID_PARAMETER;
    auto* HostBase = CapturedBase ? UcPtr(CapturedBase) : nullptr;
    auto* HostSize = CapturedViewSize ? UcPtr(CapturedViewSize) : nullptr;
    if (!HostBase || !HostSize)
        return STATUS_INVALID_PARAMETER;

    uint64_t OffsetBytes = 0;
    if (SectionOffset) {
        if (auto* HostOff = UcPtr(SectionOffset)) {
            if (HostOff->QuadPart < 0)
                return STATUS_INVALID_PARAMETER;
            OffsetBytes = (uint64_t)HostOff->QuadPart;
        }
    }

    uint64_t ReqSize = (*HostSize > 0) ? (uint64_t)(*HostSize) : (uint64_t)CommitSize;
    uint64_t ViewUc = 0;
    uint64_t MappedSize = 0;
    NTSTATUS St = SectionHandleManager::MapSectionView(
        (HANDLE)SectionToMap,
        OffsetBytes,
        ReqSize,
        Win32Protect,
        /*AutoCreateForSyntheticObject=*/true,
        ViewUc,
        MappedSize,
        (uint64_t)Process);
    if (St < 0)
        return St;

    *HostBase = (PVOID)ViewUc;
    *HostSize = (SIZE_T)MappedSize;
    if (SectionOffset) {
        if (auto* HostOff = UcPtr(SectionOffset)) {
            HostOff->QuadPart = (LONGLONG)(OffsetBytes & ~0xFFFULL);
        }
    }
    Logger::Log("{GRN}\tMmMapViewOfSection: section=%p offset=0x%llx -> view=0x%llx size=0x%llx{RESET}\n",
        SectionToMap, (unsigned long long)OffsetBytes, ViewUc, (unsigned long long)MappedSize);
    return STATUS_SUCCESS;
}

NTSTATUS h_MmCopyVirtualMemory(
    void* SourceProcess, void* SourceAddress,
    void* TargetProcess, void* TargetAddress,
    uint64_t BufferSize, uint8_t PreviousMode,
    uint64_t* ReturnSize)
{
    Logger::Log("{BLU}\tMmCopyVirtualMemory: srcProc=%p src=%p dstProc=%p dst=%p size=%llu mode=%u{RESET}\n",
        SourceProcess, SourceAddress, TargetProcess, TargetAddress, BufferSize, (unsigned)PreviousMode);
    auto* HostRet = ReturnSize ? UcPtr(ReturnSize) : nullptr;
    if (HostRet) *HostRet = 0;
    if (BufferSize == 0)
        return STATUS_SUCCESS;
    if (!SourceAddress || !TargetAddress || BufferSize > 0x10000000ULL)
        return STATUS_INVALID_PARAMETER;

    const uint64_t SrcVa = (uint64_t)SourceAddress;
    const uint64_t DstVa = (uint64_t)TargetAddress;
    if (SrcVa + BufferSize < SrcVa || DstVa + BufferSize < DstVa)
        return (NTSTATUS)0xC0000005L; // STATUS_ACCESS_VIOLATION
    if ((PreviousMode & 1u) != 0 &&
        (SrcVa >= 0x00007FFFFFFF0000ULL || (SrcVa + BufferSize) > 0x00007FFFFFFF0000ULL ||
         DstVa >= 0x00007FFFFFFF0000ULL || (DstVa + BufferSize) > 0x00007FFFFFFF0000ULL)) {
        return (NTSTATUS)0xC0000005L; // UserMode caller probing kernel VA
    }

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    const uint64_t ActiveProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    const uint64_t SrcOwner = SourceProcess ? (uint64_t)SourceProcess : ActiveProcUc;
    const uint64_t DstOwner = TargetProcess ? (uint64_t)TargetProcess : ActiveProcUc;

    auto ResolvePageBytePtr = [&](uint64_t OwnerUc, uint64_t Va, bool NeedWrite, uint8_t*& OutPtr) -> bool {
        OutPtr = nullptr;
        if (Va < 0x0000800000000000ULL) {
            uint32_t Perms = UC_PROT_NONE;
            void* PageBase = ProcessVmManager::ResolveVaForProcessNoSelfRef(OwnerUc, Va & ~0xFFFULL, Perms);
            if (PageBase) {
                if (Perms == UC_PROT_NONE || (NeedWrite && (Perms & UC_PROT_WRITE) == 0))
                    return false;
                OutPtr = (uint8_t*)PageBase + (Va & 0xFFFULL);
                return true;
            }
            if (OwnerUc == ActiveProcUc) {
                if (void* HostP = UnicornMem::UcToHost(Va)) {
                    uint32_t CurProt = UnicornMem::GetPageProtection(Va & ~0xFFFULL, UC_PROT_ALL);
                    if (CurProt == UC_PROT_NONE || (NeedWrite && (CurProt & UC_PROT_WRITE) == 0))
                        return false;
                    OutPtr = (uint8_t*)HostP;
                    return true;
                }
            }
            return false;
        }
        if (void* HostP = ProcessVmManager::ResolveVaToHostPtr(Va)) {
            OutPtr = (uint8_t*)HostP;
            return true;
        }
        if (void* HostP = UnicornMem::UcToHost(Va)) {
            OutPtr = (uint8_t*)HostP;
            return true;
        }
        return false;
    };

    uint64_t Copied = 0;
    uint8_t ScratchPage[4096];
    while (Copied < BufferSize) {
        const uint64_t CurSrc = SrcVa + Copied;
        const uint64_t CurDst = DstVa + Copied;
        const uint64_t SrcRemInPage = 0x1000ULL - (CurSrc & 0xFFFULL);
        const uint64_t DstRemInPage = 0x1000ULL - (CurDst & 0xFFFULL);
        uint64_t Chunk = BufferSize - Copied;
        if (Chunk > SrcRemInPage) Chunk = SrcRemInPage;
        if (Chunk > DstRemInPage) Chunk = DstRemInPage;

        uint8_t* SrcHost = nullptr;
        const uint8_t* SrcBytes = nullptr;
        if (ResolvePageBytePtr(SrcOwner, CurSrc, false, SrcHost)) {
            SrcBytes = SrcHost;
        } else if ((CurSrc >= 0xFFFF800000000000ULL || SrcOwner == ActiveProcUc) &&
                   Uc && uc_mem_read(Uc, CurSrc, ScratchPage, (size_t)Chunk) == UC_ERR_OK) {
            SrcBytes = ScratchPage;
        }
        if (!SrcBytes) {
            if (HostRet) *HostRet = Copied;
            return (NTSTATUS)0x8000000DL; // STATUS_PARTIAL_COPY
        }

        uint8_t* DstHost = nullptr;
        if (ResolvePageBytePtr(DstOwner, CurDst, true, DstHost)) {
            if (SrcBytes == ScratchPage) {
                memcpy(DstHost, ScratchPage, (size_t)Chunk);
            } else {
                memmove(DstHost, SrcBytes, (size_t)Chunk);
            }
        } else if ((CurDst >= 0xFFFF800000000000ULL || DstOwner == ActiveProcUc) &&
                   Uc && uc_mem_write(Uc, CurDst, SrcBytes, (size_t)Chunk) == UC_ERR_OK) {
            // Written via active engine FlatView
        } else {
            if (HostRet) *HostRet = Copied;
            return (NTSTATUS)0x8000000DL; // STATUS_PARTIAL_COPY
        }

        Copied += Chunk;
    }

    if (HostRet) *HostRet = BufferSize;
    return STATUS_SUCCESS;
}

void* h_MmGetSystemRoutineAddressFromExport(PUNICODE_STRING SystemRoutineName) {
    Logger::Log("{CYN}\tMmGetSystemRoutineAddressFromExport{RESET}\n");
    return h_MmGetSystemRoutineAddress(SystemRoutineName);
}

PVOID h_MmGetVirtualForPhysical(uint64_t PhysicalAddress) {
    Logger::Log("{BLU}\tMmGetVirtualForPhysical: PA=0x%llx{RESET}\n", PhysicalAddress);

    static std::unordered_map<uint64_t, uint64_t> PhysToVirtCache;
    static std::mutex CacheLock;

    uint64_t PagePA = PhysicalAddress & ~0xFFFULL;
    uint64_t PageOffset = PhysicalAddress & 0xFFFULL;

    if (void* HostPtr = ProcessVmManager::ResolvePhysAddrToHostPtr(PhysicalAddress)) {
        if (uint64_t DirectKernelVa = ProcessVmManager::ResolveHostPtrToGuestVa(HostPtr, /*RequireKernelSpace=*/true)) {
            Logger::Log("{GRN}\t-> resolved backing kernel VA 0x%llx{RESET}\n", DirectKernelVa);
            return (PVOID)DirectKernelVa;
        }
        void* HostPageBase = (void*)((uintptr_t)HostPtr & ~0xFFFULL);
        {
            std::lock_guard<std::mutex> Guard(CacheLock);
            auto It = PhysToVirtCache.find(PagePA);
            if (It != PhysToVirtCache.end() && ProcessVmManager::ResolveVaToHostPtr(It->second) == HostPageBase) {
                return (PVOID)(It->second + PageOffset);
            }
        }
        uint64_t AliasPage = ProcessVmManager::MapAlias(HostPageBase, 0x1000, false, UC_PROT_READ | UC_PROT_WRITE);
        if (AliasPage) {
            std::lock_guard<std::mutex> Guard(CacheLock);
            PhysToVirtCache[PagePA] = AliasPage;
            return (PVOID)(AliasPage + PageOffset);
        }
    }

    if (!ProcessVmManager::IsPhysicalAddressInRam(PhysicalAddress)) {
        Logger::Log("{YEL}\t-> PA 0x%llx is not backed and outside RAM ranges -> NULL{RESET}\n", PhysicalAddress);
        return nullptr;
    }

    {
        std::lock_guard<std::mutex> Guard(CacheLock);
        auto It = PhysToVirtCache.find(PagePA);
        if (It != PhysToVirtCache.end()) {
            return (PVOID)(It->second + PageOffset);
        }
    }

    void* SynthPageHost = ProcessVmManager::ResolveOrCreatePhysRangeHostPtr(PagePA, 0x1000);
    if (SynthPageHost) {
        uint64_t AliasPage = ProcessVmManager::MapAlias(SynthPageHost, 0x1000, false, UC_PROT_READ | UC_PROT_WRITE);
        if (AliasPage) {
            std::lock_guard<std::mutex> Guard(CacheLock);
            PhysToVirtCache[PagePA] = AliasPage;
            uint64_t Result = AliasPage + PageOffset;
            Logger::Log("{GRN}\t-> mapped synthetic RAM page VA 0x%llx for PA 0x%llx{RESET}\n", Result, PhysicalAddress);
            return (PVOID)Result;
        }
    }

    Logger::Log("{RED}\t-> failed to resolve/map backing page for PA 0x%llx{RESET}\n", PhysicalAddress);
    return nullptr;
}

PVOID h_MmAllocateContiguousNodeMemory(uint64_t NumberOfBytes, uint64_t LowestPA, uint64_t HighestPA, uint64_t BoundaryPA, ULONG Protect, uint32_t PreferredNode) {
    (void)PreferredNode;
    Logger::Log("{BLU}\tMmAllocateContiguousNodeMemory: size=0x%llx lowest=0x%llx highest=0x%llx boundary=0x%llx prot=0x%x{RESET}\n",
        NumberOfBytes, LowestPA, HighestPA, BoundaryPA, Protect);
    if (NumberOfBytes == 0 || (HighestPA != 0 && LowestPA > HighestPA))
        return nullptr;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t UcAddr = UnicornMem::AllocatePoolWithTag(Uc, NumberOfBytes, 'CnMm');
    if (UcAddr) {
        void* HostPtr = UnicornMem::UcToHost(UcAddr);
        uint64_t RegPa = HostPtr
            ? ProcessVmManager::RegisterContiguousHostRange(
                HostPtr, NumberOfBytes, LowestPA, HighestPA ? HighestPA : ~0ULL, BoundaryPA)
            : 0ULL;
        if (!RegPa) {
            UnicornMem::FreePool(Uc, UcAddr);
            return nullptr;
        }
        if (Protect != 0) {
            uint32_t Perms = NtProtectToUcPerms(Protect);
            if (Perms != UC_PROT_ALL) {
                UnicornMem::SetPageProtection(Uc, UcAddr, PAGE_ALIGN_UP(NumberOfBytes), Perms);
            }
        }
        Logger::Log("{GRN}\t-> allocated at VA 0x%llx{RESET}\n", UcAddr);
    } else {
        Logger::Log("{RED}\t-> allocation failed{RESET}\n");
    }
    return (PVOID)UcAddr;
}

void h_MmFreeContiguousMemory(PVOID BaseAddress) {
    Logger::Log("{BLU}\tMmFreeContiguousMemory: base=%p{RESET}\n", BaseAddress);
    if (BaseAddress && UnicornMem::IsTracked((uint64_t)BaseAddress)) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress);
    }
}

void h_MmFreeContiguousMemorySpecifyCache(PVOID BaseAddress, SIZE_T NumberOfBytes, uint32_t CacheType) {
    (void)NumberOfBytes; (void)CacheType;
    h_MmFreeContiguousMemory(BaseAddress);
}

PVOID h_MmAllocateMappingAddress(SIZE_T NumberOfBytes, ULONG PoolTag) {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t Addr = UnicornMem::AllocatePoolWithTag(Uc, NumberOfBytes ? NumberOfBytes : 0x1000, PoolTag ? PoolTag : 'MpAd');
    Logger::Log("{BLU}\tMmAllocateMappingAddress: size=0x%llx tag=0x%x -> 0x%llx{RESET}\n",
        (unsigned long long)NumberOfBytes, PoolTag, Addr);
    return (PVOID)Addr;
}

void h_MmFreeMappingAddress(PVOID BaseAddress, ULONG PoolTag) {
    (void)PoolTag;
    Logger::Log("{BLU}\tMmFreeMappingAddress: base=%p{RESET}\n", BaseAddress);
    if (BaseAddress && UnicornMem::IsTracked((uint64_t)BaseAddress)) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress);
    }
}

namespace {
struct ReservedMappingRecord {
    uint64_t MappingPageBase = 0;
    uint64_t MappedSpanSize = 0;
    void* OrigMappingHost = nullptr;
    void* PinnedSrcPage = nullptr;
    void* HostSrc = nullptr;
    void* HostDst = nullptr;
    uint32_t ByteCount = 0;
    bool DirectAliased = false;
};
std::mutex gReservedMappingLock;
std::unordered_map<uint64_t, ReservedMappingRecord> gReservedMappings;
} // namespace

PVOID h_MmMapLockedPagesWithReservedMapping(PVOID MappingAddress, ULONG PoolTag, PMDL MemoryDescriptorList, ULONG CacheType) {
    (void)PoolTag; (void)CacheType;
    if (!MappingAddress || !MemoryDescriptorList)
        return nullptr;
    auto* HostMdl = UcPtr(MemoryDescriptorList);
    if (!HostMdl)
        return nullptr;
    uint64_t MappingPageBase = (uint64_t)MappingAddress & ~0xFFFULL;
    uint64_t SrcPageVa = (uint64_t)HostMdl->StartVa & ~0xFFFULL;
    uint64_t SrcVa = SrcPageVa + HostMdl->ByteOffset;
    uint64_t OwnerProcUc = (uint64_t)HostMdl->Process;

    uint64_t AllocBase = 0, AllocSize = 0;
    void* AllocHost = nullptr;
    bool FoundAlloc = UnicornMem::FindAllocation(MappingPageBase, AllocBase, AllocHost, AllocSize);
    if (!FoundAlloc)
        return nullptr;
    {
        uint64_t ReservedSize = (AllocBase + AllocSize > MappingPageBase) ? (AllocBase + AllocSize - MappingPageBase) : 0;
        uint64_t NeededEnd = (uint64_t)HostMdl->ByteOffset + (uint64_t)HostMdl->ByteCount;
        if (HostMdl->ByteCount > ReservedSize || NeededEnd > ReservedSize)
            return nullptr;
    }

    uint32_t DummyPerms = 0;
    void* HostPageSrc = OwnerProcUc
        ? ProcessVmManager::ResolveVaForProcessNoSelfRef(OwnerProcUc, SrcPageVa, DummyPerms)
        : nullptr;
    if (!HostPageSrc) HostPageSrc = ProcessVmManager::ResolveVaToHostPtr(SrcPageVa);
    if (!HostPageSrc) HostPageSrc = UnicornMem::UcToHost(SrcPageVa);
    void* HostSrc = HostPageSrc ? ((uint8_t*)HostPageSrc + HostMdl->ByteOffset) : ProcessVmManager::ResolveVaToHostPtr(SrcVa);
    if (!HostSrc) HostSrc = UnicornMem::UcToHost(SrcVa);

    PVOID Ret = (PVOID)(MappingPageBase + HostMdl->ByteOffset);
    void* OrigMappingHost = (FoundAlloc && AllocHost) ? ((uint8_t*)AllocHost + (MappingPageBase - AllocBase)) : UnicornMem::UcToHost(MappingPageBase);

    uint64_t SpanSize = PAGE_ALIGN_UP((uint64_t)HostMdl->ByteOffset + (uint64_t)HostMdl->ByteCount);
    if (SpanSize == 0) SpanSize = 0x1000;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    bool DirectAliased = false;
    void* PinnedSrc = nullptr;
    if (Uc && HostPageSrc && (((uintptr_t)HostPageSrc & 0xFFFULL) == 0) &&
        FoundAlloc && (MappingPageBase + SpanSize <= AllocBase + AllocSize)) {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        if (uc_mem_unmap(Uc, MappingPageBase, SpanSize) == UC_ERR_OK) {
            if (uc_mem_map_ptr(Uc, MappingPageBase, SpanSize, UC_PROT_ALL, HostPageSrc) == UC_ERR_OK) {
                DirectAliased = true;
                PinnedSrc = HostPageSrc;
            } else if (OrigMappingHost) {
                uc_mem_map_ptr(Uc, MappingPageBase, SpanSize, UC_PROT_ALL, OrigMappingHost);
            }
        }
    }
    if (DirectAliased && PinnedSrc) {
        ProcessVmManager::PinHostBuffer(PinnedSrc);
        for (uint64_t Off = 0; Off < SpanSize; Off += 0x1000ULL) {
            KevlarBackend::NotifyWhpPageOverride(MappingPageBase + Off, true, (uint8_t*)HostPageSrc + Off, UC_PROT_ALL);
        }
    }

    void* HostDst = OrigMappingHost ? ((uint8_t*)OrigMappingHost + HostMdl->ByteOffset) : UnicornMem::UcToHost((uint64_t)Ret);
    if (!DirectAliased && HostSrc && HostDst && HostMdl->ByteCount > 0) {
        memcpy(HostDst, HostSrc, HostMdl->ByteCount);
    }

    {
        std::lock_guard<std::mutex> Guard(gReservedMappingLock);
        gReservedMappings[MappingPageBase] = ReservedMappingRecord{
            MappingPageBase, SpanSize, OrigMappingHost, PinnedSrc, HostSrc, HostDst, HostMdl->ByteCount, DirectAliased
        };
    }

    HostMdl->MappedSystemVa = Ret;
    HostMdl->MdlFlags |= 0x0001;
    return Ret;
}

void h_MmUnmapReservedMapping(PVOID BaseAddress, ULONG PoolTag, PMDL MemoryDescriptorList) {
    (void)PoolTag;
    uint64_t MappingPageBase = (uint64_t)BaseAddress & ~0xFFFULL;
    ReservedMappingRecord Rec{};
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gReservedMappingLock);
        auto It = gReservedMappings.find(MappingPageBase);
        if (It != gReservedMappings.end()) {
            Rec = It->second;
            Found = true;
            gReservedMappings.erase(It);
        }
    }

    if (Found) {
        if (Rec.DirectAliased) {
            uc_engine* Uc = UnicornThread::GetCurrentEngine();
            if (!Uc) Uc = UnicornEmu::PrimaryEngine;
            if (Uc && Rec.OrigMappingHost && Rec.MappedSpanSize > 0) {
                {
                    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                    uc_mem_unmap(Uc, Rec.MappingPageBase, Rec.MappedSpanSize);
                    uc_mem_map_ptr(Uc, Rec.MappingPageBase, Rec.MappedSpanSize, UC_PROT_ALL, Rec.OrigMappingHost);
                }
                for (uint64_t Off = 0; Off < Rec.MappedSpanSize; Off += 0x1000ULL) {
                    KevlarBackend::NotifyWhpPageOverride(Rec.MappingPageBase + Off, true, (uint8_t*)Rec.OrigMappingHost + Off, UC_PROT_ALL);
                }
            }
            if (Rec.PinnedSrcPage) {
                ProcessVmManager::UnpinHostBuffer(Rec.PinnedSrcPage);
            }
        } else if (Rec.HostSrc && Rec.HostDst && Rec.ByteCount > 0) {
            memcpy(Rec.HostSrc, Rec.HostDst, Rec.ByteCount);
        }
    }

    if (MemoryDescriptorList) {
        if (auto* HostMdl = UcPtr(MemoryDescriptorList)) {
            HostMdl->MdlFlags &= ~0x0001;
            HostMdl->MappedSystemVa = nullptr;
        }
    }
}
