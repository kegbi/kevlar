#pragma once
#include "include/common.h"

NTSTATUS h_NtQuerySystemInformation(uint32_t SystemInformationClass, uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
NTSTATUS h_NtQuerySystemInformationEx(uint32_t SystemInformationClass, PVOID InputBuffer, ULONG InputBufferLength,
    uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
NTSTATUS h_NtManageHotPatch(ULONG PatchInfoClass, PVOID PatchInfo, ULONG PatchInfoLength, PULONG ReturnLength);
NTSTATUS h_NtQuerySystemEnvironmentValueEx(PUNICODE_STRING VariableName, PVOID VendorGuid, PVOID Value, PULONG ValueLength, PULONG Attributes);
NTSTATUS h_NtQueryLicenseValue(PUNICODE_STRING ValueName, PULONG Type, PVOID Data, ULONG DataSize, PULONG ResultDataSize);
NTSTATUS h_NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation,
    ULONG ProcessInformationLength, PULONG ReturnLength);
NTSTATUS h_NtQueryInformationThread(HANDLE ThreadHandle, uint32_t ThreadInformationClass, PVOID ThreadInformation,
    ULONG ThreadInformationLength, PULONG ReturnLength);
NTSTATUS h_NtSetInformationThread(HANDLE ThreadHandle, uint32_t ThreadInformationClass, PVOID ThreadInformation,
    ULONG ThreadInformationLength);
NTSTATUS h_NtQueryInformationFile(HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass);
NTSTATUS h_ZwQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass, PVOID KeyValueInformation,
    ULONG Length, PULONG ResultLength);
NTSTATUS h_ZwQueryFullAttributesFile(OBJECT_ATTRIBUTES* ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation);
NTSTATUS h_ZwQueryVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, uint32_t MemInfoClass,
    void* MemInfo, uint64_t MemInfoLength, uint64_t* ReturnLength);

namespace NtQueryDetail {
bool TryHandleSyntheticSysInfoQuery(
    uint32_t SystemInformationClass, uintptr_t SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uint64_t CallerRva, bool IsGuestVmProfile,
    uc_engine* Engine, NTSTATUS& OutStatus);
NTSTATUS HandleSyntheticSystemProcessInfo(
    uintptr_t SystemInformation, ULONG SystemInformationLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uc_engine* Engine, ULONG& OutReturnLen);
NTSTATUS HandleSyntheticFirmwareTableInfo(
    uintptr_t SystemInformation, ULONG SystemInformationLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uint64_t CallerRva, bool IsGuestVmProfile,
    uc_engine* Engine, ULONG& OutReturnLen);
NTSTATUS FormatRegistryValueInfo(
    uint32_t InfoClass,
    const std::wstring& ValName,
    ULONG Type,
    const uint8_t* Data,
    ULONG DataSize,
    void* HostOut,
    bool HasGuestOutPtr,
    ULONG Length,
    PULONG HostResLen);
NTSTATUS QuerySyntheticLogicalProcessorRelationship(
    uint32_t RelationshipFilter,
    uint64_t ScopedCpuMask,
    uintptr_t OutGuestVa,
    ULONG OutBufferLength,
    PULONG ReturnLength);
}
