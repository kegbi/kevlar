#pragma once
#include "flt_filter.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include <cstdint>
#include <iosfwd>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace FltDetail {

constexpr uint32_t kFltFsTypeNtfs = 2u;
constexpr uint32_t kFileDeviceDiskFileSystem = 8u;
constexpr uint32_t kFltSetupAutoAttach = 0x00000001u;
constexpr uint32_t kFltTeardownFilterUnload = 0x00000001u;
constexpr uint32_t kFltCallbackDataDirty = 0x00000001u;

constexpr uint32_t kFltPreopSuccessWithCallback = 0u;
constexpr uint32_t kFltPreopSuccessNoCallback = 1u;
constexpr uint32_t kFltPreopPending = 2u;
constexpr uint32_t kFltPreopSynchronize = 3u;
constexpr uint32_t kFltPreopComplete = 4u;
constexpr uint32_t kFltPreopDisallowFastIo = 5u;

constexpr uint32_t kFltPostopFinishedProcessing = 0u;

constexpr uint16_t kFltContextVolume = 0x0001u;
constexpr uint16_t kFltContextInstance = 0x0002u;
constexpr uint16_t kFltContextFile = 0x0004u;
constexpr uint16_t kFltContextStream = 0x0008u;
constexpr uint16_t kFltContextStreamHandle = 0x0010u;
constexpr uint16_t kFltContextEnd = 0xFFFFu;

constexpr uint8_t kIrpMjOperationEnd = 0x80u;

constexpr uint32_t kFltReplaceIfExists = 1u;
constexpr uint32_t kFltKeepIfExists = 2u;

constexpr NTSTATUS kStatusFltDoNotAttach = (NTSTATUS)0xC01C000FL;
constexpr NTSTATUS kStatusFltContextAlreadyDefined = (NTSTATUS)0xC01C0002L;
constexpr NTSTATUS kStatusFltContextNotFound = (NTSTATUS)0xC0000225L; // STATUS_NOT_FOUND
constexpr NTSTATUS kStatusFltContextAllocationNotFound = (NTSTATUS)0xC01C0016L;
constexpr NTSTATUS kStatusFltInvalidContextRegistration = (NTSTATUS)0xC01C0017L;
constexpr NTSTATUS kStatusFltNameCacheMiss = (NTSTATUS)0xC01C0018L;
constexpr NTSTATUS kStatusTooManyOpenedFiles = (NTSTATUS)0xC000011FL;
constexpr NTSTATUS kStatusPortDisconnected = (NTSTATUS)0xC0000037L;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;
constexpr NTSTATUS kStatusInvalidHandle = (NTSTATUS)0xC0000008L;

struct FltContextRegistrationRaw {
    uint16_t ContextType;
    uint16_t Flags;
    uint32_t Pad0;
    uint64_t ContextCleanupCallback;
    uint64_t Size;
    uint32_t PoolTag;
    uint32_t Pad1;
    uint64_t ContextAllocateCallback;
    uint64_t ContextFreeCallback;
    uint64_t Reserved1;
};
static_assert(sizeof(FltContextRegistrationRaw) == 0x38, "FLT_CONTEXT_REGISTRATION size mismatch");

struct FltOperationRegistrationRaw {
    uint8_t MajorFunction;
    uint8_t Pad[3];
    uint32_t Flags;
    uint64_t PreOperation;
    uint64_t PostOperation;
    uint64_t Reserved1;
};
static_assert(sizeof(FltOperationRegistrationRaw) == 0x20, "FLT_OPERATION_REGISTRATION size mismatch");

struct FltIoParameterBlockRaw {
    uint32_t IrpFlags;
    uint8_t MajorFunction;
    uint8_t MinorFunction;
    uint8_t OperationFlags;
    uint8_t Reserved;
    uint64_t TargetFileObject;
    uint64_t TargetInstance;
    uint64_t Parameters[7];
};
static_assert(sizeof(FltIoParameterBlockRaw) == 0x50, "FLT_IO_PARAMETER_BLOCK size mismatch");

struct FltCallbackDataRaw {
    uint32_t Flags;
    uint32_t Pad0;
    uint64_t Thread;
    uint64_t Iopb;
    int32_t Status;
    uint32_t StatusPad;
    uint64_t Information;
    uint64_t TagData;
    uint64_t QueueLinks[2];
    uint64_t QueueContext[2];
    uint8_t RequestorMode;
    uint8_t Pad1[7];
};
static_assert(sizeof(FltCallbackDataRaw) == 0x58, "FLT_CALLBACK_DATA size mismatch");

struct FltRelatedObjectsRaw {
    uint16_t Size;
    uint16_t TransactionContext;
    uint32_t Pad0;
    uint64_t Filter;
    uint64_t Volume;
    uint64_t Instance;
    uint64_t FileObject;
    uint64_t Transaction;
};
static_assert(sizeof(FltRelatedObjectsRaw) == 0x30, "FLT_RELATED_OBJECTS size mismatch");

struct FltVolumePropertiesRaw {
    uint32_t DeviceType;
    uint32_t DeviceCharacteristics;
    uint32_t DeviceObjectFlags;
    uint32_t AlignmentRequirement;
    uint16_t SectorSize;
    uint16_t Flags;
    uint32_t Pad0;
    UNICODE_STRING FileSystemDriverName;
    UNICODE_STRING FileSystemDeviceName;
    UNICODE_STRING RealDeviceName;
};
static_assert(sizeof(FltVolumePropertiesRaw) == 0x48, "FLT_VOLUME_PROPERTIES size mismatch");

struct FltFileNameInformationRaw {
    uint16_t Size;
    uint16_t NamesParsed;
    uint32_t Format;
    UNICODE_STRING Name;
    UNICODE_STRING Volume;
    UNICODE_STRING Share;
    UNICODE_STRING Extension;
    UNICODE_STRING Stream;
    UNICODE_STRING FinalComponent;
    UNICODE_STRING ParentDir;
};
static_assert(sizeof(FltFileNameInformationRaw) == 0x78, "FLT_FILE_NAME_INFORMATION size mismatch");

struct FltContextRegEntry {
    uint16_t ContextType = 0;
    uint16_t Flags = 0;
    uint64_t CleanupCallbackUc = 0;
    uint64_t Size = 0;
    uint32_t PoolTag = 0;
    uint64_t AllocateCallbackUc = 0;
    uint64_t FreeCallbackUc = 0;
};

struct FltOpRegEntry {
    uint8_t MajorFunction = 0;
    uint32_t Flags = 0;
    uint64_t PreOperationUc = 0;
    uint64_t PostOperationUc = 0;
};

struct FltFilterState {
    uint64_t FilterUc = 0;
    uint64_t DriverObjectUc = 0;
    uint32_t Flags = 0;
    uint16_t Version = 0;
    uint32_t RefCount = 1;
    bool FilteringStarted = false;
    bool UnloadInvoked = false;
    uint64_t UnloadCallbackUc = 0;
    uint64_t InstanceSetupCallbackUc = 0;
    uint64_t InstanceQueryTeardownCallbackUc = 0;
    uint64_t InstanceTeardownStartCallbackUc = 0;
    uint64_t InstanceTeardownCompleteCallbackUc = 0;
    uint64_t GenerateFileNameCallbackUc = 0;
    uint64_t NormalizeNameComponentCallbackUc = 0;
    uint64_t NormalizeContextCleanupCallbackUc = 0;
    std::vector<FltContextRegEntry> ContextRegs;
    std::vector<FltOpRegEntry> OpRegs;
    std::vector<uint64_t> Instances;
    std::vector<uint64_t> ServerPorts;
    std::wstring FilterName = L"MiniFilter";
};

struct FltVolumeState {
    uint64_t VolumeUc = 0;
    uint64_t DiskDeviceUc = 0;
    uint32_t DeviceType = kFileDeviceDiskFileSystem;
    uint32_t FileSystemType = kFltFsTypeNtfs;
    uint32_t RefCount = 1;
    std::wstring VolumeName = L"\\Device\\HarddiskVolume3";
    std::wstring FsDriverName = L"NTFS";
    std::wstring FsDeviceName = L"\\Ntfs";
    std::wstring RealDeviceName = L"\\Device\\HarddiskVolume3";
};

struct FltInstanceState {
    uint64_t InstanceUc = 0;
    uint64_t FilterUc = 0;
    uint64_t VolumeUc = 0;
    uint32_t RefCount = 1;
    bool Attached = true;
};

struct FltContextEntry {
    uint64_t BaseUc = 0;       // Guest pool base ([0x20 header][payload])
    uint64_t PayloadUc = 0;    // BaseUc + 0x20
    uint64_t FilterUc = 0;
    uint16_t ContextType = 0;
    uint32_t PayloadSize = 0;
    uint32_t PoolTag = 0;
    uint64_t CleanupCallbackUc = 0;
    uint64_t FreeCallbackUc = 0;
    int32_t RefCount = 1;
    bool CleanupInvoked = false;
    bool Freed = false;
    uint64_t AttachedTarget = 0;
    uint16_t AttachedType = 0;
};

inline bool IsOwnedPoolBase(uint64_t Va) {
    if (!Va) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(Va);
    return It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr;
}

inline uc_engine* CurrentUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

inline void SafeFreePool(uc_engine* Uc, uint64_t Va) {
    if (Va && IsOwnedPoolBase(Va)) {
        UnicornMem::FreePool(Uc ? Uc : CurrentUc(), Va);
    }
}

extern std::mutex gFltStateMu;
extern std::unordered_map<uint64_t, FltFilterState> gFltFilters;
extern std::unordered_map<uint64_t, FltVolumeState> gFltVolumes;
extern std::unordered_map<uint64_t, FltInstanceState> gFltInstances;
extern std::unordered_map<uint64_t, uint64_t> gFltCbdToIopb;

void RegisterFltExport(const char* Name, PVOID Fn);
bool LookupFilterContextReg(uint64_t FilterUc, uint16_t ContextType, FltContextRegEntry& Out);
uint64_t EnsureDefaultVolumeLocked(uc_engine* Uc);
bool LookupInstanceFilterAndVolume(uint64_t InstanceUc, uint64_t& OutFilterUc, uint64_t& OutVolumeUc);

// Cross-module hooks implemented in flt_comm_and_context.cpp
void CloseOwnedPortsForFilter(uint64_t FilterUc);
void ReleaseContextsForTarget(uint64_t TargetUc, uint16_t ContextType);
void ResetCommAndContextState();
void ExportPortsSnapshot(std::ostream& Out);
void ImportPortSnapshotRow(uint64_t ServerPortUc, uint64_t FilterUc, uint64_t Cookie,
    uint64_t ConnectCb, uint64_t DisconnectCb, uint64_t MessageCb, int32_t MaxConn, const std::string& HexPortName);
std::string EncodeWideHexFlt(const std::wstring& W);
std::wstring DecodeWideHexFlt(const std::string& H);
void RegisterCommAndContextExports();
void RegisterFileAndWorkItemExports();

} // namespace FltDetail
