#pragma once
#include "include/common.h"

namespace SectionHandleManager {
    HANDLE AllocateHandle(uint64_t MaxSize = 0, HANDLE BackingFile = nullptr, const wchar_t* OptionalName = nullptr, bool ReadOnly = false);
    NTSTATUS CreateSection(
        uint64_t MaxSize,
        HANDLE BackingFile,
        const wchar_t* OptionalName,
        bool ReadOnly,
        ULONG AllocationAttributes,
        const wchar_t* FileNtPath,
        HANDLE& OutHandle,
        bool Permanent = false);
    bool IsSectionPermanent(HANDLE HandleOrObj);
    bool MakeSectionTemporary(HANDLE HandleOrObj);
    HANDLE DuplicateHandle(HANDLE SourceHandle);
    NTSTATUS OpenNamedSection(const wchar_t* Name, ACCESS_MASK DesiredAccess, HANDLE& OutHandle);
    bool IsSectionHandle(HANDLE Handle);
    bool GetSectionInfo(HANDLE Handle, uint64_t& OutMaxSize, HANDLE& OutBackingFile);
    void RegisterSectionObject(uint64_t GuestObjUc, HANDLE SectionHandle);
    HANDLE ResolveSectionObjectToHandle(uint64_t GuestObjOrHandle);
    NTSTATUS MapSectionView(
        HANDLE HandleOrObj,
        uint64_t SectionOffsetBytes,
        uint64_t RequestedSize,
        ULONG Win32Protect,
        bool AutoCreateForSyntheticObject,
        uint64_t& OutViewVa,
        uint64_t& OutViewSize,
        uint64_t OwnerProcUc = 0,
        bool KernelSpace = false);
    bool UnmapSectionView(uint64_t BaseAddress, uint64_t OwnerProcUc = 0);
    bool LookupMappedViewImagePath(uint64_t BaseAddress, std::wstring& OutPath, uint64_t* OutViewBase = nullptr, uint64_t* OutViewSize = nullptr);
    void FreeHandle(HANDLE Handle);
    bool LookupSectionName(HANDLE HandleOrObj, std::wstring& OutName);
    void CollectNamedSections(std::vector<std::wstring>& OutNames);
}

uint32_t NtProtectToUcPerms(ULONG Protect);
ULONG UcPermsToNtProtect(uint32_t Perms);
uint64_t ReadBackingFileBytes(HANDLE BackingFile, void* Dst, uint64_t MaxBytes);

namespace ProcessVmManager {
    struct GuestUserMappingSpan {
        uint64_t Base = 0;
        uint64_t Size = 0;
        uint32_t UcPerms = 0;
    };
    uint64_t GetCurrentProcessSpaceUc();
    uint64_t ResolveProcessHandleToUc(HANDLE ProcessHandle);
    void SwitchAddressSpace(uint64_t PrevProcUc, uint64_t TargetProcUc);
    void MapActiveProcessVmToEngine(uc_engine* TargetUc, uint64_t OwnerProcUc);
    void DetachEngine(uc_engine* TargetUc);
    bool QueryVirtualMemory(HANDLE ProcessHandle, uint64_t BaseAddr, PMEMORY_BASIC_INFORMATION OutMbi);
    bool QueryMappedFilename(HANDLE ProcessHandle, uint64_t BaseAddr, std::wstring& OutPath);
    void RegisterExternalView(uint64_t OwnerProcUc, uint64_t BaseVa, uint64_t Size, void* HostBuf, ULONG Protect, ULONG MemType, const std::wstring& ImagePath, uc_engine* MappedUc);
    void UnregisterExternalView(uint64_t OwnerProcUc, uint64_t BaseVa);
    uint64_t ReserveCrossProcessVa(uint64_t OwnerProcUc, uint64_t AlignedSize);
    void* ResolveVaToHostPtr(uint64_t Va);
    void* ResolveVaForProcessNoSelfRef(uint64_t OwnerProcUc, uint64_t PageVa, uint32_t& OutUcPerms);
    void CollectProcessUserMappings(uint64_t OwnerProcUc, std::vector<GuestUserMappingSpan>& OutSpans);
    void* EnsureSpecificPhysicalPage(uint64_t PhysPagePa);
    uint64_t AllocatePageTablePhysicalPage(void*& OutHostPage);
    void* LookupRegisteredPhysPageHostNoSync(uint64_t PhysPagePa);
    void* ResolveProcessOrAliasVaToHostPtr(uint64_t Va);
    void* ResolveProcessVaRange(uint64_t OwnerUc, uint64_t Addr, uint64_t ReqSize);
    void* ResolvePhysAddrToHostPtr(uint64_t PhysAddr);
    uint64_t ResolveHostPtrToGuestVa(void* HostPtr, bool RequireKernelSpace = false);
    bool IsPhysicalAddressInRam(uint64_t PhysAddr);
    uint64_t RegisterContiguousHostRange(void* HostPtr, uint64_t Size, uint64_t LowestPa = 0, uint64_t HighestPa = ~0ULL, uint64_t BoundaryPa = 0);
    void UnregisterPhysicalPagesForHostRange(void* HostPtr, uint64_t Size);
    void* ResolveOrCreatePhysRangeHostPtr(uint64_t PhysPageBase, uint64_t SpanBytes);
    bool ResolveOrCreatePhysPages(uint64_t PhysPageBase, uint64_t SpanBytes, std::vector<void*>& OutHostPages);
    void PinHostBuffer(void* HostBuf);
    void UnpinHostBuffer(void* HostBuf);
    uint64_t MapAlias(void* HostBuf, uint64_t Size, bool UserMode, uint32_t UcPerms = UC_PROT_ALL);
    uint64_t MapPagesAlias(const std::vector<void*>& HostPages, bool UserMode, uint32_t UcPerms = UC_PROT_ALL);
    void UnmapAlias(uint64_t AliasBase);
    uint64_t GetPhysicalAddressForHostPtr(void* HostPtr);
    void ExportPhysicalMappings(std::vector<std::pair<uint64_t, uint64_t>>& OutGuestVaToPhysPage, uint64_t& OutNextPhys, uint64_t& OutNextLowPhys);
    void ImportPhysicalMappings(const std::vector<std::pair<uint64_t, uint64_t>>& GuestVaToPhysPage, uint64_t NextPhys, uint64_t NextLowPhys);
    void GetAllocatedPhysRanges(uint64_t& OutLowEnd, uint64_t& OutHighEnd);
}

NTSTATUS h_ZwCreateSection(
    PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes,
    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle);
NTSTATUS h_ZwMapViewOfSection(
    HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress,
    uint64_t ZeroBits, uint64_t CommitSize, PLARGE_INTEGER SectionOffset,
    uint64_t* ViewSize, uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect);
NTSTATUS h_ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);
NTSTATUS h_ZwProtectVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize,
    ULONG NewProtect, PULONG OldProtect);
NTSTATUS h_ZwLockVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType);
NTSTATUS h_ZwUnlockVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType);
NTSTATUS h_ZwFlushInstructionCache(
    HANDLE ProcessHandle, void* BaseAddress, uint64_t Length);
NTSTATUS h_ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits,
    uint64_t* RegionSize, ULONG AllocationType, ULONG Protect);
NTSTATUS h_NtAllocateVirtualMemoryEx(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize,
    ULONG AllocationType, ULONG PageProtection,
    PVOID ExtendedParameters, ULONG ExtendedParameterCount);
NTSTATUS h_ZwFreeVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG FreeType);
NTSTATUS h_ZwReadVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesRead);
NTSTATUS h_ZwWriteVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesWritten);
NTSTATUS h_ZwDuplicateObject(
    HANDLE SourceProcessHandle, HANDLE SourceHandle,
    HANDLE TargetProcessHandle, PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options);
