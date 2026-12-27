#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

struct uc_struct;
using uc_engine = uc_struct;

namespace WdfLoader {

void RegisterWdfExports();
void ResetAll();
NTSTATUS FireWdfDeviceAdd(uint64_t DriverObjUc = 0, uint64_t PdoObjUc = 0);

} // namespace WdfLoader

// Exact x64 KMDF 1.15 ABI layouts.
struct WDF_VERSION_X64 {
    uint32_t Major;
    uint32_t Minor;
    uint32_t Build;
};
static_assert(sizeof(WDF_VERSION_X64) == 0x0C, "WDF_VERSION_X64 must be 0x0C bytes");

struct WDF_BIND_INFO_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t Component;
    WDF_VERSION_X64 Version;
    uint32_t FuncCount;
    uint64_t FuncTable;
    uint64_t Module;
};
static_assert(sizeof(WDF_BIND_INFO_X64) == 0x30, "WDF_BIND_INFO_X64 must be 0x30 bytes");
static_assert(offsetof(WDF_BIND_INFO_X64, Component) == 0x08, "Component offset");
static_assert(offsetof(WDF_BIND_INFO_X64, Version) == 0x10, "Version offset");
static_assert(offsetof(WDF_BIND_INFO_X64, FuncCount) == 0x1C, "FuncCount offset");
static_assert(offsetof(WDF_BIND_INFO_X64, FuncTable) == 0x20, "FuncTable offset");
static_assert(offsetof(WDF_BIND_INFO_X64, Module) == 0x28, "Module offset");

struct WDF_DRIVER_GLOBALS_X64 {
    uint64_t Driver;
    uint32_t DriverFlags;
    uint32_t DriverTag;
    char DriverName[32];
    uint8_t DisplaceDriverUnload;
    uint8_t Pad[7];
};
static_assert(sizeof(WDF_DRIVER_GLOBALS_X64) == 0x38, "WDF_DRIVER_GLOBALS_X64 must be 0x38 bytes");
static_assert(offsetof(WDF_DRIVER_GLOBALS_X64, DriverName) == 0x10, "DriverName offset");
static_assert(offsetof(WDF_DRIVER_GLOBALS_X64, DisplaceDriverUnload) == 0x30, "DisplaceDriverUnload offset");

struct WDF_OBJECT_ATTRIBUTES_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t EvtCleanupCallback;
    uint64_t EvtDestroyCallback;
    uint32_t ExecutionLevel;
    uint32_t SynchronizationScope;
    uint64_t ParentObject;
    uint64_t ContextSizeOverride;
    uint64_t ContextTypeInfo;
};
static_assert(sizeof(WDF_OBJECT_ATTRIBUTES_X64) == 0x38, "WDF_OBJECT_ATTRIBUTES_X64 must be 0x38 bytes");
static_assert(offsetof(WDF_OBJECT_ATTRIBUTES_X64, EvtCleanupCallback) == 0x08, "EvtCleanupCallback offset");
static_assert(offsetof(WDF_OBJECT_ATTRIBUTES_X64, EvtDestroyCallback) == 0x10, "EvtDestroyCallback offset");
static_assert(offsetof(WDF_OBJECT_ATTRIBUTES_X64, ParentObject) == 0x20, "ParentObject offset");
static_assert(offsetof(WDF_OBJECT_ATTRIBUTES_X64, ContextTypeInfo) == 0x30, "ContextTypeInfo offset");

struct WDF_OBJECT_CONTEXT_TYPE_INFO_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t ContextName;
    uint64_t ContextSize;
    uint64_t UniqueType;
    uint64_t EvtDriverGetUniqueContextType;
};
static_assert(sizeof(WDF_OBJECT_CONTEXT_TYPE_INFO_X64) == 0x28, "WDF_OBJECT_CONTEXT_TYPE_INFO_X64 must be 0x28 bytes");
static_assert(offsetof(WDF_OBJECT_CONTEXT_TYPE_INFO_X64, ContextSize) == 0x10, "ContextSize offset");
static_assert(offsetof(WDF_OBJECT_CONTEXT_TYPE_INFO_X64, UniqueType) == 0x18, "UniqueType offset");

struct WDF_DRIVER_CONFIG_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t EvtDriverDeviceAdd;
    uint64_t EvtDriverUnload;
    uint32_t DriverInitFlags;
    uint32_t DriverPoolTag;
};
static_assert(sizeof(WDF_DRIVER_CONFIG_X64) == 0x20, "WDF_DRIVER_CONFIG_X64 must be 0x20 bytes");
static_assert(offsetof(WDF_DRIVER_CONFIG_X64, EvtDriverDeviceAdd) == 0x08, "EvtDriverDeviceAdd offset");
static_assert(offsetof(WDF_DRIVER_CONFIG_X64, EvtDriverUnload) == 0x10, "EvtDriverUnload offset");

inline constexpr uint32_t kWdfPowerDeviceD3Final = 5u;

struct WDF_CLASS_LIBRARY_INFO_X64 {
    uint32_t Size;
    WDF_VERSION_X64 Version;
    uint64_t ClassLibraryInitialize;
    uint64_t ClassLibraryDeinitialize;
    uint64_t ClassLibraryBindClient;
    uint64_t ClassLibraryUnbindClient;
};
static_assert(sizeof(WDF_CLASS_LIBRARY_INFO_X64) == 0x30, "WDF_CLASS_LIBRARY_INFO_X64 must be 0x30 bytes");
static_assert(offsetof(WDF_CLASS_LIBRARY_INFO_X64, Version) == 0x04, "Version offset");
static_assert(offsetof(WDF_CLASS_LIBRARY_INFO_X64, ClassLibraryInitialize) == 0x10, "ClassLibraryInitialize offset");
static_assert(offsetof(WDF_CLASS_LIBRARY_INFO_X64, ClassLibraryDeinitialize) == 0x18, "ClassLibraryDeinitialize offset");
static_assert(offsetof(WDF_CLASS_LIBRARY_INFO_X64, ClassLibraryBindClient) == 0x20, "ClassLibraryBindClient offset");
static_assert(offsetof(WDF_CLASS_LIBRARY_INFO_X64, ClassLibraryUnbindClient) == 0x28, "ClassLibraryUnbindClient offset");

struct WDF_INTERFACE_HEADER_X64 {
    uint64_t InterfaceType;
    uint32_t InterfaceSize;
    uint32_t Pad0;
};
static_assert(sizeof(WDF_INTERFACE_HEADER_X64) == 0x10, "WDF_INTERFACE_HEADER_X64 must be 0x10 bytes");
static_assert(offsetof(WDF_INTERFACE_HEADER_X64, InterfaceSize) == 0x08, "InterfaceSize offset");

struct WDF_LOADER_INTERFACE_X64 {
    WDF_INTERFACE_HEADER_X64 Header;
    uint64_t RegisterLibrary;
    uint64_t VersionBind;
    uint64_t VersionUnbind;
    uint64_t DiagnosticsValueByNameAsULONG;
};
static_assert(sizeof(WDF_LOADER_INTERFACE_X64) == 0x30, "WDF_LOADER_INTERFACE_X64 must be 0x30 bytes");
static_assert(offsetof(WDF_LOADER_INTERFACE_X64, RegisterLibrary) == 0x10, "RegisterLibrary offset");
static_assert(offsetof(WDF_LOADER_INTERFACE_X64, VersionBind) == 0x18, "VersionBind offset");
static_assert(offsetof(WDF_LOADER_INTERFACE_X64, VersionUnbind) == 0x20, "VersionUnbind offset");
static_assert(offsetof(WDF_LOADER_INTERFACE_X64, DiagnosticsValueByNameAsULONG) == 0x28, "DiagnosticsValueByNameAsULONG offset");

struct WDF_PNPPOWER_EVENT_CALLBACKS_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t EvtDeviceD0Entry;
    uint64_t EvtDeviceD0EntryPostInterruptsEnabled;
    uint64_t EvtDeviceD0Exit;
    uint64_t EvtDeviceD0ExitPreInterruptsDisabled;
    uint64_t EvtDevicePrepareHardware;
    uint64_t EvtDeviceReleaseHardware;
};
static_assert(sizeof(WDF_PNPPOWER_EVENT_CALLBACKS_X64) == 0x38, "WDF_PNPPOWER_EVENT_CALLBACKS_X64 must be 0x38 bytes");
static_assert(offsetof(WDF_PNPPOWER_EVENT_CALLBACKS_X64, EvtDeviceD0Entry) == 0x08, "EvtDeviceD0Entry offset");
static_assert(offsetof(WDF_PNPPOWER_EVENT_CALLBACKS_X64, EvtDeviceD0Exit) == 0x18, "EvtDeviceD0Exit offset");
static_assert(offsetof(WDF_PNPPOWER_EVENT_CALLBACKS_X64, EvtDevicePrepareHardware) == 0x28, "EvtDevicePrepareHardware offset");
static_assert(offsetof(WDF_PNPPOWER_EVENT_CALLBACKS_X64, EvtDeviceReleaseHardware) == 0x30, "EvtDeviceReleaseHardware offset");

struct WDF_FILEOBJECT_CONFIG_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t EvtDeviceFileCreate;
    uint64_t EvtFileClose;
    uint64_t EvtFileCleanup;
    uint32_t AutoForwardCleanupClose;
    uint32_t FileObjectClass;
};
static_assert(sizeof(WDF_FILEOBJECT_CONFIG_X64) == 0x28, "WDF_FILEOBJECT_CONFIG_X64 must be 0x28 bytes");
static_assert(offsetof(WDF_FILEOBJECT_CONFIG_X64, EvtDeviceFileCreate) == 0x08, "EvtDeviceFileCreate offset");
static_assert(offsetof(WDF_FILEOBJECT_CONFIG_X64, EvtFileClose) == 0x10, "EvtFileClose offset");
static_assert(offsetof(WDF_FILEOBJECT_CONFIG_X64, EvtFileCleanup) == 0x18, "EvtFileCleanup offset");
static_assert(offsetof(WDF_FILEOBJECT_CONFIG_X64, AutoForwardCleanupClose) == 0x20, "AutoForwardCleanupClose offset");
static_assert(offsetof(WDF_FILEOBJECT_CONFIG_X64, FileObjectClass) == 0x24, "FileObjectClass offset");

namespace WdfInternal {

enum class WdfObjKind : uint32_t {
    Generic = 0,
    Driver,
    DeviceInit,
    Device,
    IoTarget,
    IoQueue,
    Request,
    Memory,
    String,
    Collection,
    RegistryKey,
    SpinLock,
    WaitLock,
    Timer,
    Dpc,
    WorkItem,
    FileObject,
};

struct WdfContextSlot {
    uint64_t TypeInfoVa = 0;
    uint64_t UniqueTypeVa = 0;
    uint64_t BufferUc = 0;
    uint64_t Size = 0;
};

struct WdfObjectRecord {
    uint64_t Handle = 0;
    WdfObjKind Kind = WdfObjKind::Generic;
    uint64_t ParentHandle = 0;
    uint64_t BindGlobals = 0;
    int32_t RefCount = 1;
    bool Deleting = false;
    bool CleanedUp = false;
    bool Destroyed = false;
    uint64_t EvtCleanupCallback = 0;
    uint64_t EvtDestroyCallback = 0;
    std::vector<uint64_t> Children;
    std::vector<WdfContextSlot> Contexts;

    // Driver / Device / DeviceInit fields
    uint64_t DriverObjUc = 0;
    uint64_t RegPathUc = 0;
    uint64_t RegPathBufUc = 0;
    std::wstring RegPathStr;
    uint64_t EvtDriverDeviceAdd = 0;
    uint64_t EvtDriverUnload = 0;
    uint64_t PdoObjUc = 0;
    uint64_t DevObjUc = 0;
    uint64_t AttachedDevUc = 0;
    uint64_t DriverHandle = 0;
    uint64_t DefaultQueueHandle = 0;
    uint64_t IoTargetHandle = 0;
    std::wstring DeviceName;
    std::wstring SymLinkName;
    std::wstring InterfaceLink;
    std::wstring SddlString;
    uint32_t IoType = 2; // WdfDeviceIoBuffered
    uint32_t DeviceType = 0x22; // FILE_DEVICE_UNKNOWN
    uint32_t Characteristics = 0;
    uint8_t Exclusive = 0;
    uint8_t IsControl = 0;
    uint8_t ShutdownFlags = 0;
    uint64_t EvtDeviceShutdownNotification = 0;

    // PnP/Power & FileObject fields
    uint64_t EvtDevicePrepareHardware = 0;
    uint64_t EvtDeviceReleaseHardware = 0;
    uint64_t EvtDeviceD0Entry = 0;
    uint64_t EvtDeviceD0Exit = 0;
    bool PnpStarted = false;
    uint64_t EvtDeviceFileCreate = 0;
    uint64_t EvtFileClose = 0;
    uint64_t EvtFileCleanup = 0;
    uint32_t AutoForwardCleanupClose = 0;
    uint32_t FileObjectClass = 0;
    bool HasFileObjAttrs = false;
    WDF_OBJECT_ATTRIBUTES_X64 FileObjAttrs{};
    uint64_t WdmFileObjUc = 0;
    uint64_t FileObjDevHandle = 0;

    // Queue fields
    uint64_t QueueDevHandle = 0;
    uint32_t QueueDispatchType = 1; // 1=Sequential, 2=Parallel, 3=Manual
    uint32_t QueuePowerManaged = 0;
    uint8_t QueueIsDefault = 0;
    uint8_t QueueStarted = 1;
    uint8_t QueuePurged = 0;
    uint64_t EvtIoDefault = 0;
    uint64_t EvtIoRead = 0;
    uint64_t EvtIoWrite = 0;
    uint64_t EvtIoDeviceControl = 0;
    uint64_t EvtIoInternalDeviceControl = 0;
    uint64_t EvtIoStop = 0;
    uint64_t EvtIoResume = 0;
    uint64_t EvtIoCanceledOnQueue = 0;
    std::deque<uint64_t> PendingRequests;

    // Request fields
    uint64_t IrpUc = 0;
    uint64_t ReqDevHandle = 0;
    uint64_t ReqQueueHandle = 0;
    uint64_t ReqFileObject = 0;
    uint64_t ReqInformation = 0;
    uint64_t ReqInputMemHandle = 0;
    uint64_t ReqOutputMemHandle = 0;
    uint64_t ReqFormatBufUc = 0;
    uint32_t ReqFormatBufLen = 0;
    uint32_t ReqIoctlCode = 0;
    uint32_t ReqInputLen = 0;
    uint32_t ReqOutputLen = 0;
    NTSTATUS ReqCompletionStatus = 0;
    uint8_t ReqMajorFunction = 0;
    uint8_t ReqMinorFunction = 0;
    uint8_t ReqCompleted = 0;
    uint8_t ReqOwnsIrp = 0;
    uint8_t ReqCancelable = 0;
    uint64_t ReqEvtCancel = 0;

    // Memory / String / Collection / Registry
    uint64_t MemBufUc = 0;
    uint64_t MemSize = 0;
    uint8_t MemOwnsBuf = 0;
    std::wstring StrText;
    uint64_t StrUsUc = 0;
    uint64_t StrBufUc = 0;
    std::vector<uint64_t> CollectionItems;
    uint64_t RegKeyHandle = 0;
    std::wstring RegKeyPath;

    // Sync / Timer / Dpc / WorkItem
    uint64_t SyncObjUc = 0;
    uint64_t AuxObjUc = 0;
    uint64_t SyncCallbackUc = 0;
    uint32_t TimerPeriodMs = 0;
    uint8_t SavedIrql = 0;
    uint8_t SyncStarted = 0;
    HANDLE WorkItemDoneEvent = nullptr;
};

uc_engine* CurrentUc();
bool IsOwnedPoolBase(uint64_t UcAddr);
void SafeFreePool(uc_engine* Uc, uint64_t UcAddr);
bool ReadUnicodeString(uint64_t UsVa, std::wstring& Out);
uint64_t AllocGuestUnicodeString(uc_engine* Uc, const std::wstring& Str, uint64_t& OutBufUc);
bool WriteGuestUnicodeString(uc_engine* Uc, uint64_t UsVa, const std::wstring& Str);

// Registry helpers (strictly leaf mutex gObjMu inside wdf_core.cpp).
uint64_t CreateObject(
    WdfObjKind Kind,
    uint64_t BindGlobals,
    uint64_t AttributesVa,
    uint64_t DefaultParent,
    NTSTATUS* OutStatus,
    const std::function<void(WdfObjectRecord&)>& Init = nullptr);
bool AccessObject(uint64_t Handle, const std::function<void(WdfObjectRecord&)>& Fn);
bool AccessObjectConst(uint64_t Handle, const std::function<void(const WdfObjectRecord&)>& Fn);
void ReferenceObject(uint64_t Handle);
void DereferenceObject(uint64_t Handle);
void DeleteObjectTree(uint64_t Handle, bool Force = false);
void DestroyObjectsForBind(uint64_t BindGlobals);
void FreeRecordResources(WdfObjectRecord& Rec);
uint64_t FindOrCreateContext(uint64_t Handle, uint64_t TypeInfoVa, uint64_t ContextSizeOverride, bool CreateIfMissing, NTSTATUS* OutStatus);
uint64_t FindDriverHandleForObject(uint64_t BindGlobals, uint64_t DriverObjUc);
bool ReadObjAttrs(uint64_t AttrsVa, WDF_OBJECT_ATTRIBUTES_X64& Out);

struct PnpStartItem {
    uint64_t DevHandle = 0;
    uint64_t EvtPrepareHardware = 0;
    uint64_t EvtD0Entry = 0;
};
void ClaimUnstartedNonControlDevices(uint64_t DrvHandle, std::vector<PnpStartItem>& Out);
uint64_t MapOrCreateWdfFileObject(uint64_t DevHandle, uint64_t WdmFileObjUc);
uint64_t LookupWdfFileObject(uint64_t WdmFileObjUc);
void UnmapWdfFileObject(uint64_t WdmFileObjUc);

// Bind helpers (wdf_loader.cpp).
bool LookupBind(uint64_t GlobalsUc, uint64_t& OutDriverObjUc, uint64_t& OutRegPathUc);
uint64_t AllocSlotSentinel(const char* Name, PVOID Fn);
void PopulateCoreSlots(uint64_t* Slots);
void PopulateDeviceSlots(uint64_t* Slots);
void PopulateUtilSlots(uint64_t* Slots);
void PopulateIoSyncSlots(uint64_t* Slots);
uint64_t CreateDeviceInitObj(uint64_t Globals, uint64_t DriverHandle, uint64_t PdoObjUc, bool IsControl, const std::wstring& Sddl);
void ResetCoreState();
void ResetIoSyncState();
void ResetUtilSyncState();

// Device/WDM bridge helpers.
void MapWdmDeviceToWdf(uint64_t DevObjUc, uint64_t WdfDevice);
void UnmapWdmDevice(uint64_t DevObjUc);
uint64_t LookupWdfDeviceForWdm(uint64_t DevObjUc);
uint64_t GetIrpDispatchSentinel();
NTSTATUS DispatchWdmIrpToWdfQueue(uint64_t DevObjUc, uint64_t IrpUc);

} // namespace WdfInternal
