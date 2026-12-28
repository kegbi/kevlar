#pragma once
#include "include/common.h"
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

NTSTATUS h_FltRegisterFilter(PVOID Driver, PVOID Registration, PVOID* RetFilter);
NTSTATUS h_FltStartFiltering(PVOID Filter);
NTSTATUS h_FltUnregisterFilter(PVOID Filter);
NTSTATUS h_FltObjectReference(PVOID Object);
void h_FltObjectDereference(PVOID Object);
NTSTATUS h_FltGetFilterInformation(PVOID Filter, uint32_t InfoClass, PVOID Buffer, ULONG BufSize, PULONG BytesReturned);
PVOID h_FltGetRoutineAddress(const char* FltRoutineName);
void h_FltSetCallbackDataDirty(PVOID Data);
BOOLEAN h_FltIsCallbackDataDirty(PVOID Data);
void h_FltClearCallbackDataDirty(PVOID Data);
PVOID h_FltGetRequestorProcess(PVOID Data);
ULONG h_FltGetRequestorProcessId(PVOID Data);
NTSTATUS h_FltGetDiskDeviceObject(PVOID Volume, PVOID* DiskDevice);
NTSTATUS h_FltGetVolumeFromInstance(PVOID Instance, PVOID* Volume);
NTSTATUS h_FltGetVolumeName(PVOID Volume, PUNICODE_STRING VolumeName, PULONG BufferSizeNeeded);
NTSTATUS h_FltEnumerateVolumes(PVOID Filter, PVOID* VolumeList, ULONG VolumeListSize, PULONG NumberVolumesReturned);
NTSTATUS h_FltQueryVolumeInformation(PVOID Instance, PVOID IoStatusBlock, PVOID FsInformation, ULONG Length, uint32_t FsInformationClass);
NTSTATUS h_FltGetVolumeProperties(PVOID Volume, PVOID VolumeProperties, ULONG Length, PULONG LengthReturned);
NTSTATUS h_FltAllocateCallbackData(PVOID Instance, PVOID FileObject, PVOID* RetNewCbdData);
void h_FltFreeCallbackData(PVOID CbdData);
NTSTATUS h_FltPerformSynchronousIo(PVOID CbdData);
NTSTATUS h_FltCancellableWaitForSingleObject(PVOID Object, PLARGE_INTEGER Timeout, PVOID CbdData);
NTSTATUS h_FltCancellableWaitForMultipleObjects(ULONG Count, PVOID* ObjectArray, uint32_t WaitType, PLARGE_INTEGER Timeout, PVOID WaitBlockArray, PVOID CbdData);
NTSTATUS h_FltClose(HANDLE FileHandle);
NTSTATUS h_FltCreateFile(PVOID Filter, PVOID Instance, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags);
NTSTATUS h_FltCreateFileEx(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags);

bool FltTriggerFilterUnload(ULONG Flags = 1u);
void FltExportSnapshot(std::ostream& Out);
void FltImportSnapshotRow(uint64_t FilterUc, uint64_t UnloadCallbackUc, bool UnloadInvoked,
    uint64_t DriverObjUc = 0, bool FilteringStarted = false, uint32_t Flags = 0, uint16_t Version = 0x0202);
void FltImportOpSnapshotRow(uint64_t FilterUc, uint8_t MajorFunction, uint32_t Flags, uint64_t PreOpUc, uint64_t PostOpUc);
void FltImportVolumeSnapshotRow(uint64_t VolumeUc, uint64_t DiskDevUc, uint32_t DevType, uint32_t FsType, const std::string& HexName);
void FltImportInstanceSnapshotRow(uint64_t InstanceUc, uint64_t FilterUc, uint64_t VolumeUc, bool Attached);
void FltImportPortSnapshotRow(uint64_t ServerPortUc, uint64_t FilterUc, uint64_t Cookie,
    uint64_t ConnectCb, uint64_t DisconnectCb, uint64_t MessageCb, int32_t MaxConn, const std::string& HexPortName);
void FltResetSnapshotState();

namespace FltMgr {

struct OpDispatchResult {
    NTSTATUS Status = 0;
    uint32_t PreOpStatus = 0;
    uint32_t PostOpCalled = 0;
    uint32_t CallbacksInvoked = 0;
    uint64_t Information = 0;
};

struct PortMessageResult {
    NTSTATUS Status = 0;
    std::vector<uint8_t> ReplyBytes;
    uint32_t ReturnLength = 0;
};

void RegisterExports();
void ResetAll();

OpDispatchResult DispatchOperation(uint8_t MajorFunction, uint8_t MinorFunction, uint32_t Flags, const std::wstring& FilePath);
NTSTATUS DispatchPortConnect(const std::wstring& PortName, const std::vector<uint8_t>& ContextBytes, uint64_t* OutClientPortUc);
PortMessageResult DispatchPortMessage(const std::wstring& PortName, uint64_t ClientPortUc, const std::vector<uint8_t>& InBytes, uint32_t OutLen);
NTSTATUS DispatchPortDisconnect(const std::wstring& PortName, uint64_t ClientPortUc);

} // namespace FltMgr
