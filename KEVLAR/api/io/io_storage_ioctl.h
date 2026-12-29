#pragma once

#include <unicorn/unicorn.h>
#include <windows.h>
#include <cstdint>

namespace IoStorage {

bool TryOpenSyntheticDisk(const wchar_t* NtPath, PHANDLE HostHandleOut, PVOID HostIsb, NTSTATUS& OutStatus);
bool IsDiskHandle(HANDLE Handle);
bool CloseDiskHandle(HANDLE Handle);
void ResetHandles();

NTSTATUS DispatchIoctl(
    uc_engine* Uc,
    HANDLE FileHandle,
    ULONG IoControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    PVOID IoStatusBlock,
    PVOID HostIsb,
    HANDLE Event,
    PVOID ApcRoutine,
    PVOID ApcContext);

} // namespace IoStorage
