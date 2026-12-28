#pragma once

#include "include/common.h"
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

namespace ObjectDirectoryManager {

bool IsDirectoryHandle(HANDLE Handle);
void FreeDirectoryHandle(HANDLE Handle);
std::wstring GetDirectoryPath(HANDLE Handle);

// Resolve OBJECT_ATTRIBUTES (including RootDirectory if it is a synthetic directory, VReg, or device handle) to a full NT path.
// Rejects unknown non-null RootDirectory with STATUS_INVALID_HANDLE (0xC0000008) and leading '\' relative names with STATUS_OBJECT_PATH_SYNTAX_BAD (0xC000003B).
NTSTATUS ResolveRootedNtPath(OBJECT_ATTRIBUTES* GuestOa, std::wstring& OutPath, ULONG* OutAttrs = nullptr);
std::wstring ResolveObjectAttributesNtPath(OBJECT_ATTRIBUTES* GuestOa);

void RegisterSyntheticDriverName(const std::wstring& FullDriverPath);

void RegisterNamedObjectPath(uint64_t GuestObjUc, const std::wstring& NtPath, const std::wstring& DosPath = L"");
bool LookupNamedObjectPath(uint64_t GuestObjUc, std::wstring& OutNtPath, std::wstring& OutDosPath);

// Hermetic named events
PVOID CreateOrOpenIoNamedEvent(PUNICODE_STRING EventName, PHANDLE EventHandle, _EVENT_TYPE EvType);
NTSTATUS CreateNamedOrAnonEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, uint32_t EventType, BOOLEAN InitialState);
NTSTATUS OpenNamedEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
void PrecreateNamedEvent(const std::wstring& NtPath, bool InitialState = true);
bool LookupEventNameByHandleOrUc(uint64_t HandleOrUc, std::wstring& OutName);
bool IsPermanentEvent(uint64_t HandleOrUc);
bool MakeEventTemporary(uint64_t HandleOrUc);
void OnEventHandleClosed(HANDLE Handle);
bool IsPermanentDirectory(HANDLE Handle);
bool MakeDirectoryTemporary(HANDLE Handle);

void ExportSnapshotRows(std::ostream& Out, uint32_t& OutCount);
bool ImportSnapshotRows(std::istream& In, uint32_t ExpectedCount);
void ResetAll();

} // namespace ObjectDirectoryManager

NTSTATUS h_NtCreateDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_NtQueryDirectoryObject(
    HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength);
NTSTATUS h_NtOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
