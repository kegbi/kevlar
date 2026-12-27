#pragma once
#include "include/common.h"

typedef struct _MM_COPY_ADDRESS {
    union {
        PVOID            VirtualAddress;
        PVOID PhysicalAddress;
    };
} MM_COPY_ADDRESS, * PMMCOPY_ADDRESS;

BOOLEAN h_MmIsAddressValid(PVOID VirtualAddress);
NTSTATUS h_MmCopyMemory(PVOID TargetAddress, MM_COPY_ADDRESS SourceAddress, SIZE_T NumberOfBytes, ULONG Flags, PSIZE_T NumberOfBytesTransferred);
PVOID h_MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);
NTSTATUS h_MmUnmapViewOfSection(void* Process, void* BaseAddress);
NTSTATUS h_MmCopyVirtualMemory(void* SourceProcess, void* SourceAddress, void* TargetProcess, void* TargetAddress, uint64_t BufferSize, uint8_t PreviousMode, uint64_t* ReturnSize);
void* h_MmGetSystemRoutineAddressFromExport(PUNICODE_STRING SystemRoutineName);
PVOID h_MmGetVirtualForPhysical(uint64_t PhysicalAddress);
PVOID h_MmAllocateContiguousNodeMemory(uint64_t NumberOfBytes, uint64_t LowestPA, uint64_t HighestPA, uint64_t BoundaryPA, ULONG Protect = PAGE_READWRITE, uint32_t PreferredNode = 0);
void h_MmFreeContiguousMemory(PVOID BaseAddress);
void h_MmFreeContiguousMemorySpecifyCache(PVOID BaseAddress, SIZE_T NumberOfBytes, uint32_t CacheType);
PVOID h_MmAllocateMappingAddress(SIZE_T NumberOfBytes, ULONG PoolTag);
void h_MmFreeMappingAddress(PVOID BaseAddress, ULONG PoolTag);
PVOID h_MmMapLockedPagesWithReservedMapping(PVOID MappingAddress, ULONG PoolTag, PMDL MemoryDescriptorList, ULONG CacheType);
void h_MmUnmapReservedMapping(PVOID BaseAddress, ULONG PoolTag, PMDL MemoryDescriptorList);
NTSTATUS h_MmMapViewOfSection(PVOID SectionToMap, PVOID Process, PVOID* CapturedBase, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T CapturedViewSize, uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect);
PVOID h_MmLockPagableDataSection(PVOID AddressWithinSection);
void h_MmLockPagableSectionByHandle(PVOID ImageSectionHandle);
void h_MmUnlockPagableImageSection(PVOID ImageSectionHandle);
PVOID h_MmPageEntireDriver(PVOID AddressWithinSection);
void h_MmResetDriverPaging(PVOID AddressWithinSection);
ULONG h_MmIsDriverVerifying(_DRIVER_OBJECT* DriverObject);
ULONG h_MmIsDriverVerifyingByAddress(PVOID AddressWithinSection);
NTSTATUS h_MmIsVerifierEnabled(PULONG VerifierFlags);
BOOLEAN h_VfIsVerificationEnabled(ULONG VfObjectType, PVOID Object);
void MmResetPagableSectionState();
