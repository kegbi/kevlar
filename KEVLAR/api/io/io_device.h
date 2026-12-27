#pragma once
#include "include/common.h"
#include <iosfwd>
#include <vector>
#include <mutex>
#include <string>

namespace DeviceTracker {

struct DeviceInfo {
    uint64_t UcAddr;
    std::wstring DeviceName;
    std::wstring SymLinkName;
    ULONG DeviceType;
};

extern std::vector<DeviceInfo> Devices;
extern std::mutex DeviceLock;

uint64_t FindByName(const std::wstring& Name);
uint64_t FindOrCreateSystemDeviceByName(const std::wstring& Name);
uint64_t GetFirst();
const DeviceInfo* GetByIndex(size_t Index);
size_t GetCount();

NTSTATUS OpenGuestDeviceHandle(const wchar_t* PathStr, HANDLE& OutHandle, ACCESS_MASK DesiredAccess = 0xC0100080u, ULONG CreateOptions = 0u);
bool IsGuestDeviceHandle(HANDLE Handle);
bool LookupGuestDeviceHandle(HANDLE Handle, uint64_t& OutDevUc, uint64_t& OutFileObjUc, ACCESS_MASK* OutGrantedAccess = nullptr);
NTSTATUS CloseGuestDeviceHandle(HANDLE Handle);

}

NTSTATUS h_IoCreateDevice(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType, ULONG DeviceCharacteristics, BOOLEAN Exclusive, _DEVICE_OBJECT** DeviceObject);
NTSTATUS h_IoCreateFileEx(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, void* IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength, void* CreateFileType, PVOID InternalParameters, ULONG Options, void* DriverContext);
PVOID h_IoCreateController(ULONG Size);
void h_IoDeleteController(PVOID ControllerObject);
void h_IoAllocateController(PVOID ControllerObject, _DEVICE_OBJECT* DeviceObject, PVOID ExecutionRoutine, PVOID Context);
void h_IoFreeController(PVOID ControllerObject);
bool IoReferenceControllerIfValid(uint64_t ObjUc);
bool IoDereferenceControllerIfValid(uint64_t ObjUc);
void IoResetControllerState();
void h_KeInitializeDeviceQueue(PVOID DeviceQueue);
BOOLEAN h_KeInsertDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry);
BOOLEAN h_KeInsertByKeyDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry, ULONG SortKey);
PVOID h_KeRemoveDeviceQueue(PVOID DeviceQueue);
PVOID h_KeRemoveByKeyDeviceQueue(PVOID DeviceQueue, ULONG SortKey);
PVOID h_KeRemoveByKeyDeviceQueueIfBusy(PVOID DeviceQueue, ULONG SortKey);
BOOLEAN h_KeRemoveEntryDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry);
NTSTATUS h_IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
NTSTATUS h_IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName);
NTSTATUS h_ZwOpenSymbolicLinkObject(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_ZwQuerySymbolicLinkObject(HANDLE LinkHandle, PUNICODE_STRING LinkTarget, PULONG ReturnedLength);
bool IsSyntheticSymbolicLinkHandle(HANDLE Handle);
void FreeSyntheticSymbolicLinkHandle(HANDLE Handle);
BOOL h_IoIsSystemThread(_ETHREAD* thread);
void h_IoDeleteDevice(_DEVICE_OBJECT* obj);
void* h_IoGetTopLevelIrp();
void h_IoSetTopLevelIrp(void* Irp);
NTSTATUS h_IoQueryFileDosDeviceName(PVOID fileObject, PVOID* name_info);
NTSTATUS h_IoWMIOpenBlock(LPCGUID Guid, ULONG DesiredAccess, PVOID* DataBlockObject);
NTSTATUS h_IoWMIQueryAllData(PVOID DataBlockObject, PULONG InOutBufferSize, PVOID OutBuffer);
bool IoWmiCloseBlockIfTracked(uint64_t ObjUc);
bool IoWmiLookupBlockGuid(uint64_t ObjUc, GUID& OutGuid);
void h_IofCompleteRequest(void* pirp, CHAR boost);
NTSTATUS h_IoRegisterDeviceInterface(_DEVICE_OBJECT* PhysicalDeviceObject, const GUID* InterfaceClassGuid, PUNICODE_STRING ReferenceString, PUNICODE_STRING SymbolicLinkName);
NTSTATUS h_IoSetDeviceInterfaceState(PUNICODE_STRING SymbolicLinkName, BOOLEAN Enable);
NTSTATUS h_IoGetDeviceInterfaces(const GUID* InterfaceClassGuid, _DEVICE_OBJECT* PhysicalDeviceObject, ULONG Flags, wchar_t** SymbolicLinkList);
NTSTATUS h_IoGetDeviceInterfaceAlias(PUNICODE_STRING SymbolicLinkName, const GUID* AliasInterfaceClassGuid, PUNICODE_STRING AliasSymbolicLinkName);
NTSTATUS h_IoOpenDeviceInterfaceRegistryKey(PUNICODE_STRING SymbolicLinkName, ACCESS_MASK DesiredAccess, PHANDLE DeviceInterfaceRegKey);
uint64_t IoResolveEnabledDeviceInterfaceTarget(const std::wstring& RawLink, std::wstring* OutTargetDeviceName = nullptr);
void IoCleanupDeviceInterfacesForDevice(uint64_t DeletingDevUc);
PVOID h_IoCreateNotificationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle);
PVOID h_IoCreateSynchronizationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle);
PVOID h_IoGetAttachedDevice(_DEVICE_OBJECT* DeviceObject);
PVOID h_IoGetAttachedDeviceReference(_DEVICE_OBJECT* DeviceObject);
_DEVICE_OBJECT* h_IoAttachDeviceToDeviceStack(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice);
NTSTATUS h_IoAttachDeviceToDeviceStackSafe(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice, _DEVICE_OBJECT** AttachedToDeviceObject);
NTSTATUS h_IoAttachDevice(_DEVICE_OBJECT* SourceDevice, PUNICODE_STRING TargetDevice, _DEVICE_OBJECT** AttachedDevice);
void h_IoDetachDevice(_DEVICE_OBJECT* TargetDevice);
PVOID h_IoGetLowerDeviceObject(_DEVICE_OBJECT* DeviceObject);
PVOID h_IoGetDeviceAttachmentBaseRef(_DEVICE_OBJECT* DeviceObject);
bool IoReferenceDeviceIfValid(uint64_t ObjUc);
bool IoDereferenceDeviceIfValid(uint64_t ObjUc);
void IoDetachOnDeviceDelete(uint64_t DeletingDevUc);
void IoInitDevObjExtension(uint64_t DevUc, _DEVICE_OBJECT* HostDev, uint64_t ExtUc, void* HostExt);
PVOID h_IoGetRelatedDeviceObject(PVOID FileObject);
PVOID h_IoGetRequestorProcess(PVOID Irp);
ULONG h_IoGetRequestorProcessId(PVOID Irp);
NTSTATUS h_IoGetDeviceProperty(_DEVICE_OBJECT* DeviceObject, uint32_t DeviceProperty, ULONG BufferLength, PVOID PropertyBuffer, PULONG ResultLength);
PVOID h_IoAllocateIrp(CCHAR StackSize, BOOLEAN ChargeQuota);
void h_IoFreeIrp(PVOID Irp);
void h_IoInitializeIrp(PVOID Irp, USHORT PacketSize, CCHAR StackSize);
NTSTATUS h_IofCallDriver(_DEVICE_OBJECT* DeviceObject, PVOID Irp);
BOOLEAN h_FsRtlIsNameInExpression(PUNICODE_STRING Expression, PUNICODE_STRING Name, BOOLEAN IgnoreCase, PWCH UpcaseTable);
void h_FsRtlPostStackOverflow(PVOID Context, PVOID Event, PVOID StackOverflowRoutine);
NTSTATUS h_IoRegisterPlugPlayNotification(uint32_t EventCategory, ULONG EventCategoryFlags, PVOID EventCategoryData, PVOID DriverObject, PVOID CallbackRoutine, PVOID Context, PVOID* NotificationEntry);
NTSTATUS h_IoUnregisterPlugPlayNotification(PVOID NotificationEntry);
NTSTATUS h_IoUnregisterPlugPlayNotificationEx(PVOID NotificationEntry);
void IoExportPnpSnapshot(std::ostream& Out);
void IoImportDeviceInterfaceSnapshotRow(uint64_t PdoUc, const std::string& GuidHex, bool Enabled, const std::string& RefHex, const std::string& LinkHex);
void IoImportPnpNotifySnapshotRow(uint64_t EntryUc, uint32_t EventCategory, ULONG EventCategoryFlags, const std::string& GuidHex, uint64_t TargetFileObjUc, uint64_t DriverObjUc, uint64_t CallbackUc, uint64_t ContextUc);
void IoResetPnpAndDeviceInterfaces();
void* h_IoThreadToProcess(void* Thread);
PVOID h_IoAllocateWorkItem(_DEVICE_OBJECT* DeviceObject);
void h_IoFreeWorkItem(PVOID IoWorkItem);
void h_IoQueueWorkItem(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context);
void h_IoQueueWorkItemEx(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context);
void h_IoInitializeWorkItem(PVOID IoObject, PVOID IoWorkItem);
void h_IoUninitializeWorkItem(PVOID IoWorkItem);
ULONG h_IoSizeofWorkItem();
void h_ExQueueWorkItem(PVOID WorkItem, uint32_t QueueType);
bool HasActiveKernelWorkItems();
void DrainKernelWorkItems(DWORD MaxWaitMs = 2000);
NTSTATUS h_IoRegisterShutdownNotification(_DEVICE_OBJECT* DeviceObject);
void h_IoUnregisterShutdownNotification(_DEVICE_OBJECT* DeviceObject);
uint32_t IoDispatchRegisteredShutdownNotifications();
void IoExportShutdownSnapshot(std::ostream& Out);
void IoImportShutdownSnapshotRow(uint64_t DevUc);
void IoResetDeviceStackAndShutdownState();
NTSTATUS h_IoCreateDeviceSecure(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType, ULONG DeviceCharacteristics, BOOLEAN Exclusive, PUNICODE_STRING DefaultSDDLString, void* DeviceClassGuid, _DEVICE_OBJECT** DeviceObject);
NTSTATUS h_IoValidateDeviceIoControlAccess(void* Irp, ULONG RequiredAccess);

PVOID h_IoBuildDeviceIoControlRequest(
    ULONG IoControlCode,
    _DEVICE_OBJECT* DeviceObject,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    BOOLEAN InternalDeviceIoControl,
    _KEVENT* Event,
    void* IoStatusBlock);
PVOID h_IoBuildSynchronousFsdRequest(
    ULONG MajorFunction,
    _DEVICE_OBJECT* DeviceObject,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER StartingOffset,
    _KEVENT* Event,
    void* IoStatusBlock);
PVOID h_IoBuildAsynchronousFsdRequest(
    ULONG MajorFunction,
    _DEVICE_OBJECT* DeviceObject,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER StartingOffset,
    void* IoStatusBlock);
bool IoFinalizeSecondaryIrpOnComplete(uint64_t IrpUcAddr, _IRP* HostIrp, size_t* OutMaxUserCopyBytes);
void IoUntrackSecondaryIrpOnFree(uint64_t IrpUcAddr);

PVOID h_IoAllocateErrorLogEntry(PVOID IoObject, UCHAR EntrySize);
void h_IoWriteErrorLogEntry(PVOID ElEntry);
void h_IoFreeErrorLogEntry(PVOID ElEntry);

NTSTATUS h_PoCallDriver(_DEVICE_OBJECT* DeviceObject, PVOID Irp);
void h_PoStartNextPowerIrp(PVOID Irp);
ULONG h_PoSetPowerState(_DEVICE_OBJECT* DeviceObject, uint32_t Type, ULONG State);
NTSTATUS h_PoRegisterPowerSettingCallback(_DEVICE_OBJECT* DeviceObject, LPCGUID SettingGuid, PVOID Callback, PVOID Context, PVOID* Handle);
NTSTATUS h_PoUnregisterPowerSettingCallback(PVOID Handle);

void h_IoAcquireCancelSpinLock(uint8_t* Irql);
void h_IoReleaseCancelSpinLock(uint8_t Irql);
BOOLEAN h_IoCancelIrp(PVOID Irp);
NTSTATUS h_IoSetCompletionRoutineEx(
    _DEVICE_OBJECT* DeviceObject,
    PVOID Irp,
    PVOID CompletionRoutine,
    PVOID Context,
    BOOLEAN InvokeOnSuccess,
    BOOLEAN InvokeOnError,
    BOOLEAN InvokeOnCancel);
uint64_t IoConsumeCompletionDeviceOverride(uint64_t SlotUc);
void IoPurgeCompletionOverridesForIrp(uint64_t IrpUc, uint64_t IrpByteSize);
void IoResetCancelAndCompletionState();

NTSTATUS h_IoCsqInitialize(
    PVOID Csq,
    PVOID CsqInsertIrp,
    PVOID CsqRemoveIrp,
    PVOID CsqPeekNextIrp,
    PVOID CsqAcquireLock,
    PVOID CsqReleaseLock,
    PVOID CsqCompleteCanceledIrp);
NTSTATUS h_IoCsqInitializeEx(
    PVOID Csq,
    PVOID CsqInsertIrpEx,
    PVOID CsqRemoveIrp,
    PVOID CsqPeekNextIrp,
    PVOID CsqAcquireLock,
    PVOID CsqReleaseLock,
    PVOID CsqCompleteCanceledIrp);
void h_IoCsqInsertIrp(PVOID Csq, PVOID Irp, PVOID Context);
NTSTATUS h_IoCsqInsertIrpEx(PVOID Csq, PVOID Irp, PVOID Context, PVOID InsertContext);
PVOID h_IoCsqRemoveIrp(PVOID Csq, PVOID Context);
PVOID h_IoCsqRemoveNextIrp(PVOID Csq, PVOID PeekContext);

void h_IoRegisterDriverReinitialization(_DRIVER_OBJECT* DriverObject, PVOID DriverReinitializationRoutine, PVOID Context);
void h_IoRegisterBootDriverReinitialization(_DRIVER_OBJECT* DriverObject, PVOID DriverReinitializationRoutine, PVOID Context);
uint32_t IoDispatchDriverReinitializationRoutines(bool DriverEntrySucceeded);
void IoResetCsqAndReinitState();
NTSTATUS h_IoQueryFullDriverPath(_DRIVER_OBJECT* DriverObject, PUNICODE_STRING FullPath);
