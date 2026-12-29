#pragma once
#include "include/common.h"

struct RamRange {
    uint64_t base;
    uint64_t size;
};

extern RamRange myRam[9];
extern uint64_t AllocatedContiguous;

uint32_t GetSimulatedPhysicalPageCount();
RamRange* h_MmGetPhysicalMemoryRanges();
PVOID h_MmAllocateContiguousMemory(SIZE_T NumberOfBytes, uintptr_t HighestAcceptableAddress);
PVOID h_MmAllocateContiguousMemorySpecifyCache(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress, uintptr_t BoundaryAddressMultiple, uint32_t CacheType);
PVOID h_MmAllocateContiguousMemorySpecifyCacheNode(SIZE_T NumberOfBytes, uintptr_t LowestAcceptableAddress, uintptr_t HighestAcceptableAddress, uintptr_t BoundaryAddressMultiple, uint32_t CacheType, uint32_t PreferredNode);
unsigned long long h_MmGetPhysicalAddress(uint64_t BaseAddress);
PVOID h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t CacheType);
PVOID k_MmMapIoSpaceEx(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect);
void h_MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes);
