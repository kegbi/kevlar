#pragma once
#include "include/common.h"

void* hM_AllocPoolTag(uint32_t pooltype, size_t size, ULONG tag);
void* hM_AllocPool(uint32_t pooltype, size_t size);
void h_DeAllocPoolTag(uintptr_t ptr, ULONG tag);
void h_DeAllocPool(uintptr_t ptr);
void* h_ExAllocatePool2(uint64_t Flags, size_t NumberOfBytes, ULONG Tag);
void* h_ExAllocatePool3(uint64_t Flags, size_t NumberOfBytes, ULONG Tag, PVOID ExtendedParameters, ULONG ExtendedParametersCount);
PVOID h_ExAllocatePoolZero(uint32_t PoolType, size_t NumberOfBytes);
PVOID h_ExAllocatePoolWithQuotaTag(uint32_t PoolType, SIZE_T NumberOfBytes, ULONG Tag);
PVOID h_ExAllocatePoolWithQuota(uint32_t PoolType, SIZE_T NumberOfBytes);
void h_ExInitializeNPagedLookasideList(PVOID Lookaside, PVOID Allocate, PVOID Free, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth);
void h_ExInitializePagedLookasideList(PVOID Lookaside, PVOID Allocate, PVOID Free, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth);
void h_ExDeleteNPagedLookasideList(PVOID Lookaside);
void h_ExDeletePagedLookasideList(PVOID Lookaside);
NTSTATUS h_ExInitializeLookasideListEx(PVOID Lookaside, PVOID AllocateEx, PVOID FreeEx, uint32_t PoolType, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth);
void h_ExDeleteLookasideListEx(PVOID Lookaside);
PVOID h_ExAllocateFromNPagedLookasideList(PVOID Lookaside);
void h_ExFreeToNPagedLookasideList(PVOID Lookaside, PVOID Entry);
PVOID h_ExAllocateFromPagedLookasideList(PVOID Lookaside);
void h_ExFreeToPagedLookasideList(PVOID Lookaside, PVOID Entry);
