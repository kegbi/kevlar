#include "include/common.h"
#include "api/io/io_driver_ext.h"
#include "api/io/io_device.h"
#include "api/ex/ex_misc.h"
#include "api/ke/ke_event.h"
#include "api/ke/ke_misc.h"
#include "api/ob/ob_object.h"
#include "core/object/handle_manager.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr NTSTATUS kStatusSuccess                = (NTSTATUS)0x00000000L;
constexpr NTSTATUS kStatusPending                = (NTSTATUS)0x00000103L;
constexpr NTSTATUS kStatusInvalidParameter       = (NTSTATUS)0xC000000DL;
constexpr NTSTATUS kStatusMoreProcessingRequired = (NTSTATUS)0xC0000016L;
constexpr NTSTATUS kStatusBufferTooSmall         = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusObjectNameCollision    = (NTSTATUS)0xC0000035L;
constexpr NTSTATUS kStatusInsufficientResources  = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusNotFound               = (NTSTATUS)0xC0000225L;

constexpr uint32_t kMaxDriverExtBytes            = 0x10000000u;
constexpr uint32_t kMaxDevIfcPropBytes           = 0x00100000u;
constexpr int      kMaxDriverExtChainHops        = 64;
constexpr UCHAR    kSlInvokeAll                  = 0xE0u; // CANCEL(0x20)|SUCCESS(0x40)|ERROR(0x80)

constexpr uint64_t kDrvObjDriverExtensionOff     = 0x30u;
constexpr uint64_t kDrvExtClientExtOff           = 0x28u;
constexpr uint64_t kDrvExtHdrSize                = 0x10u; // { NextClientExt(8), ClientId(8) }
constexpr uint64_t kKpcrStackBaseOff             = 0x08u; // High stack limit
constexpr uint64_t kKpcrStackLimitOff            = 0x10u; // Low stack limit
constexpr uint64_t kKthreadStackLimitOff         = 0x30u;
constexpr uint64_t kKthreadStackBaseOff          = 0x38u;
constexpr uint64_t kKthreadThreadFlagsOff        = 0x78u;
constexpr uint64_t kKthreadStateOff              = 0x184u;
constexpr uint64_t kKthreadBasePriorityOff       = 0x233u;
constexpr uint32_t kKthreadFlagTerminatingMask   = 0x8000u;
constexpr uint8_t  kKthreadStateTerminated       = 4u;
constexpr size_t   kDevPropKeySize               = 20u; // GUID(16) + ULONG pid(4)
constexpr size_t   kGroupAffinitySize            = 16u;
constexpr size_t   kDpcWatchdogInfoSize          = 20u;

static_assert(offsetof(_DRIVER_OBJECT, DriverExtension) == kDrvObjDriverExtensionOff,
    "DriverObject->DriverExtension offset mismatch");
static_assert(offsetof(_DRIVER_EXTENSION, ClientDriverExtension) == kDrvExtClientExtOff,
    "DriverExtension->ClientDriverExtension offset mismatch");

struct DrvExtKey {
    uint64_t DriverObjectUc = 0;
    uint64_t ClientIdUc = 0;
    bool operator==(const DrvExtKey& Other) const {
        return DriverObjectUc == Other.DriverObjectUc && ClientIdUc == Other.ClientIdUc;
    }
};
struct DrvExtKeyHash {
    size_t operator()(const DrvExtKey& K) const noexcept {
        size_t H1 = std::hash<uint64_t>{}(K.DriverObjectUc);
        size_t H2 = std::hash<uint64_t>{}(K.ClientIdUc);
        return H1 ^ (H2 + 0x9E3779B97F4A7C15ULL + (H1 << 6) + (H1 >> 2));
    }
};
struct SyncCallCtx {
    uint64_t EvUc = 0;
    uint32_t Ref = 0;
    bool Signaled = false;
};
struct DevIfcPropKey {
    std::wstring NormLink;
    std::array<uint8_t, kDevPropKeySize> PropKey{};
    ULONG Lcid = 0;
    bool operator==(const DevIfcPropKey& Other) const {
        return Lcid == Other.Lcid && PropKey == Other.PropKey && NormLink == Other.NormLink;
    }
};
struct DevIfcPropKeyHash {
    size_t operator()(const DevIfcPropKey& K) const noexcept {
        size_t H = std::hash<std::wstring>{}(K.NormLink);
        H ^= std::hash<ULONG>{}(K.Lcid) + 0x9E3779B97F4A7C15ULL + (H << 6) + (H >> 2);
        for (uint8_t B : K.PropKey)
            H ^= (size_t)B + 0x9E3779B97F4A7C15ULL + (H << 6) + (H >> 2);
        return H;
    }
};
struct DevIfcPropValue {
    ULONG Type = 0;
    std::vector<uint8_t> Data;
};

// Stateless leaf mutexes (never nested, never held across InvokeGuestFunction,
// AllocatePool*, FreePool, PoolLock, EngineLock, h_IofCallDriver, or h_KeWaitForSingleObject).
std::mutex gDrvExtMu;
std::unordered_map<DrvExtKey, uint64_t, DrvExtKeyHash> gDriverExts;
std::unordered_map<uint64_t, uint64_t> gDriverExtChainHeads;

std::mutex gSyncCallMu;
uint64_t gNextSyncCallToken = 0x53594E4300000001ULL;
std::unordered_map<uint64_t, SyncCallCtx> gSyncCallCtxs;

std::mutex gActivityMu;
std::unordered_map<uint64_t, GUID> gIrpActivityIds;
std::unordered_map<uint64_t, uint64_t> gThreadActivityIds;

std::mutex gDevIfcPropMu;
std::unordered_map<DevIfcPropKey, DevIfcPropValue, DevIfcPropKeyHash> gDevIfcProps;

uc_engine* GetActiveEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}
bool ReadBytes(uint64_t Va, void* Dst, size_t Size) {
    return UnicornMem::ReadGuestBytes(GetActiveEngine(), Va, Dst, Size);
}
bool WriteBytes(uint64_t Va, const void* Src, size_t Size) {
    return UnicornMem::WriteGuestBytes(GetActiveEngine(), Va, Src, Size);
}

void CloseOwnedEventHandle(uintptr_t EvH) {
    if (!EvH) return;
    HANDLE H = (HANDLE)EvH;
    if (HandleManager::IsOwnedHostHandle(H)) {
        HandleManager::UnregisterOwnedHostHandle(H);
        CloseHandle(H);
    }
}

void ReleaseSyncCallRef(uint64_t Token) {
    uint64_t FreeEvUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gSyncCallMu);
        auto It = gSyncCallCtxs.find(Token);
        if (It == gSyncCallCtxs.end()) return;
        if (It->second.Ref > 0) It->second.Ref--;
        if (It->second.Ref == 0) {
            FreeEvUc = It->second.EvUc;
            gSyncCallCtxs.erase(It);
        }
    }
    if (FreeEvUc) {
        uintptr_t EvH = HandleManager::RemoveMap(FreeEvUc);
        CloseOwnedEventHandle(EvH);
        if (UnicornMem::IsTracked(FreeEvUc))
            UnicornMem::FreePool(GetActiveEngine(), FreeEvUc);
    }
}

NTSTATUS NTAPI SyncCallCompletionSentinel(_DEVICE_OBJECT* Dev, _IRP* Irp, PVOID Context) {
    (void)Dev; (void)Irp;
    const uint64_t Token = (uint64_t)Context;
    uint64_t EvUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gSyncCallMu);
        auto It = gSyncCallCtxs.find(Token);
        if (It != gSyncCallCtxs.end()) {
            It->second.Signaled = true;
            EvUc = It->second.EvUc;
        }
    }
    if (EvUc) h_KeSetEvent((_KEVENT*)EvUc, 0, FALSE);
    ReleaseSyncCallRef(Token);
    return kStatusMoreProcessingRequired;
}

std::mutex gSyncCallSentinelMu;
uint64_t gSyncCallCompletionSentinel = 0;

uint64_t GetSyncCallCompletionSentinel() {
    {
        std::lock_guard<std::mutex> Guard(gSyncCallSentinelMu);
        if (gSyncCallCompletionSentinel) return gSyncCallCompletionSentinel;
    }
    uint64_t NewSentinel = UnicornEmu::AllocateSentinel("IoSynchronousCallDriverCompletion", (PVOID)SyncCallCompletionSentinel);
    std::lock_guard<std::mutex> Guard(gSyncCallSentinelMu);
    if (!gSyncCallCompletionSentinel) gSyncCallCompletionSentinel = NewSentinel;
    return gSyncCallCompletionSentinel;
}

std::wstring NormalizeDevIfcSymlink(const std::wstring& Raw) {
    std::wstring Out = Raw;
    while (Out.size() > 1 && (Out.back() == L'\\' || Out.back() == L'/')) Out.pop_back();
    if (_wcsnicmp(Out.c_str(), L"\\DosDevices\\", 12) == 0) Out = L"\\??\\" + Out.substr(12);
    else if (_wcsnicmp(Out.c_str(), L"\\GLOBAL??\\", 10) == 0) Out = L"\\??\\" + Out.substr(10);
    else if (_wcsnicmp(Out.c_str(), L"\\\\?\\", 4) == 0) Out = L"\\??\\" + Out.substr(4);
    else if (_wcsnicmp(Out.c_str(), L"\\\\.\\", 4) == 0) Out = L"\\??\\" + Out.substr(4);
    for (wchar_t& C : Out) C = (wchar_t)towlower(C);
    return Out;
}

void QueryCurrentStackLimits(uint64_t& OutLow, uint64_t& OutHigh) {
    OutLow = 0; OutHigh = 0;
    if (uc_engine* Uc = GetActiveEngine()) {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            uint64_t High = 0, Low = 0;
            if (ReadBytes(GsBase + kKpcrStackBaseOff, &High, sizeof(High)) &&
                ReadBytes(GsBase + kKpcrStackLimitOff, &Low, sizeof(Low)) && Low != 0 && High != 0) {
                OutLow = Low; OutHigh = High;
            }
        }
    }
    if (OutLow == 0 || OutHigh == 0) {
        if (uint64_t ThrUc = UnicornThread::GetCurrentEthreadUc()) {
            uint64_t Low = 0, High = 0;
            if (ReadBytes(ThrUc + kKthreadStackLimitOff, &Low, sizeof(Low)) &&
                ReadBytes(ThrUc + kKthreadStackBaseOff, &High, sizeof(High)) && Low != 0 && High != 0) {
                OutLow = Low; OutHigh = High;
            }
        }
    }
    if (OutLow == 0 || OutHigh == 0) { OutLow = STACK_BASE_UC; OutHigh = STACK_BASE_UC + STACK_SIZE_UC; }
    if (OutLow > OutHigh) std::swap(OutLow, OutHigh);
}

bool ValidateCreateFileCommon(PHANDLE FileHandle, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, ULONG CreateFileType) {
    if (!FileHandle || !ObjectAttributes || !IoStatusBlock || CreateFileType > 2u) return false;
    uint64_t HandleProbe = 0;
    OBJECT_ATTRIBUTES OaProbe{};
    _IO_STATUS_BLOCK IsbProbe{};
    return ReadBytes((uint64_t)FileHandle, &HandleProbe, sizeof(HandleProbe)) &&
           ReadBytes((uint64_t)ObjectAttributes, &OaProbe, sizeof(OaProbe)) &&
           ReadBytes((uint64_t)IoStatusBlock, &IsbProbe, sizeof(IsbProbe));
}

// 1. IoAllocateDriverObjectExtension
NTSTATUS h_IoAllocateDriverObjectExtension(PVOID DriverObject, PVOID ClientIdentificationAddress, ULONG DriverObjectExtensionSize, PVOID* DriverObjectExtension) {
    if (!DriverObjectExtension) return kStatusInvalidParameter;
    uint64_t ZeroOut = 0;
    if (!WriteBytes((uint64_t)DriverObjectExtension, &ZeroOut, sizeof(ZeroOut))) return kStatusInvalidParameter;
    if (!DriverObject) return kStatusInvalidParameter;
    uint64_t DrvExtUc = 0;
    if (!ReadBytes((uint64_t)DriverObject + kDrvObjDriverExtensionOff, &DrvExtUc, sizeof(DrvExtUc))) return kStatusInvalidParameter;
    if (DriverObjectExtensionSize > kMaxDriverExtBytes) return kStatusInsufficientResources;

    uint64_t GuestPrevHead = 0;
    if (DrvExtUc != 0 && !ReadBytes(DrvExtUc + kDrvExtClientExtOff, &GuestPrevHead, sizeof(GuestPrevHead))) {
        DrvExtUc = 0; GuestPrevHead = 0;
    }

    uc_engine* Uc = GetActiveEngine();
    if (!Uc) return kStatusInsufficientResources;
    const size_t TotalBytes = (size_t)kDrvExtHdrSize + (size_t)DriverObjectExtensionSize;
    const uint64_t HdrUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'eDoI');
    if (!HdrUc) return kStatusInsufficientResources;
    if (void* HostBuf = UnicornMem::UcToHost(HdrUc)) {
        memset(HostBuf, 0, TotalBytes);
    } else {
        std::vector<uint8_t> Zeros(TotalBytes, 0);
        if (!WriteBytes(HdrUc, Zeros.data(), TotalBytes)) {
            UnicornMem::FreePool(Uc, HdrUc);
            return kStatusInsufficientResources;
        }
    }

    const uint64_t DrvUc = (uint64_t)DriverObject;
    const uint64_t ClientIdUc = (uint64_t)ClientIdentificationAddress;
    const DrvExtKey Key{ DrvUc, ClientIdUc };
    uint64_t PrevHead = 0;
    bool Collision = false;
    {
        std::lock_guard<std::mutex> Guard(gDrvExtMu);
        if (gDriverExts.find(Key) != gDriverExts.end()) {
            Collision = true;
        } else {
            auto HeadIt = gDriverExtChainHeads.find(DrvUc);
            PrevHead = (HeadIt != gDriverExtChainHeads.end()) ? HeadIt->second : GuestPrevHead;
            gDriverExts.emplace(Key, HdrUc);
            gDriverExtChainHeads[DrvUc] = HdrUc;
        }
    }
    if (Collision) {
        UnicornMem::FreePool(Uc, HdrUc);
        return kStatusObjectNameCollision;
    }

    uint64_t NodeHdr[2] = { PrevHead, ClientIdUc };
    WriteBytes(HdrUc, NodeHdr, sizeof(NodeHdr));
    if (DrvExtUc != 0) WriteBytes(DrvExtUc + kDrvExtClientExtOff, &HdrUc, sizeof(HdrUc));
    uint64_t DataUc = HdrUc + kDrvExtHdrSize;
    return WriteBytes((uint64_t)DriverObjectExtension, &DataUc, sizeof(DataUc)) ? kStatusSuccess : kStatusInvalidParameter;
}

// 2. IoGetDriverObjectExtension
PVOID h_IoGetDriverObjectExtension(PVOID DriverObject, PVOID ClientIdentificationAddress) {
    if (!DriverObject) return nullptr;
    const uint64_t DrvUc = (uint64_t)DriverObject;
    const uint64_t ClientIdUc = (uint64_t)ClientIdentificationAddress;
    {
        std::lock_guard<std::mutex> Guard(gDrvExtMu);
        auto It = gDriverExts.find(DrvExtKey{ DrvUc, ClientIdUc });
        if (It != gDriverExts.end()) return (PVOID)(It->second + kDrvExtHdrSize);
    }
    uint64_t DrvExtUc = 0, CurUc = 0;
    if (!ReadBytes(DrvUc + kDrvObjDriverExtensionOff, &DrvExtUc, sizeof(DrvExtUc)) || !DrvExtUc) return nullptr;
    if (!ReadBytes(DrvExtUc + kDrvExtClientExtOff, &CurUc, sizeof(CurUc))) return nullptr;
    for (int Hop = 0; CurUc != 0 && Hop < kMaxDriverExtChainHops; ++Hop) {
        uint64_t NodeHdr[2] = {};
        if (!ReadBytes(CurUc, NodeHdr, sizeof(NodeHdr))) break;
        if (NodeHdr[1] == ClientIdUc) return (PVOID)(CurUc + kDrvExtHdrSize);
        if (NodeHdr[0] == CurUc) break;
        CurUc = NodeHdr[0];
    }
    return nullptr;
}

// 3. IoSynchronousCallDriver
NTSTATUS h_IoSynchronousCallDriver(_DEVICE_OBJECT* DeviceObject, PVOID Irp) {
    if (!DeviceObject || !Irp) return kStatusInvalidParameter;
    const uint64_t DevUc = (uint64_t)DeviceObject;
    const uint64_t IrpUc = (uint64_t)Irp;
    uint8_t DevProbe[sizeof(_DEVICE_OBJECT)] = {};
    _IRP IrpSnap{};
    if (!ReadBytes(DevUc, DevProbe, sizeof(DevProbe)) || !ReadBytes(IrpUc, &IrpSnap, sizeof(IrpSnap)))
        return kStatusInvalidParameter;
    if (IrpSnap.CurrentLocation <= 1 || !IrpSnap.Tail.Overlay.CurrentStackLocation)
        return kStatusInvalidParameter;

    const uint64_t NextSpUc = (uint64_t)IrpSnap.Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION);
    _IO_STACK_LOCATION NextSp{};
    if (!ReadBytes(NextSpUc, &NextSp, sizeof(NextSp))) return kStatusInvalidParameter;

    uc_engine* Uc = GetActiveEngine();
    if (!Uc) return kStatusInsufficientResources;
    const uint64_t EvUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(_KEVENT), 'vEoI');
    if (!EvUc) return kStatusInsufficientResources;
    std::vector<uint8_t> ZeroEv(sizeof(_KEVENT), 0);
    WriteBytes(EvUc, ZeroEv.data(), ZeroEv.size());
    h_KeInitializeEvent((_KEVENT*)EvUc, NotificationEvent, FALSE);

    uint64_t Token = 0;
    {
        std::lock_guard<std::mutex> Guard(gSyncCallMu);
        Token = gNextSyncCallToken++;
        gSyncCallCtxs[Token] = SyncCallCtx{ EvUc, 2u, false };
    }

    if (uint64_t PriorOverride = IoConsumeCompletionDeviceOverride(NextSpUc))
        IoDereferenceDeviceIfValid(PriorOverride);

    // Install completion sentinel WITHOUT zeroing MajorFunction / Parameters.
    const uint64_t SentinelVa = GetSyncCallCompletionSentinel();
    UCHAR ControlVal = kSlInvokeAll;
    WriteBytes(NextSpUc + offsetof(_IO_STACK_LOCATION, CompletionRoutine), &SentinelVa, sizeof(SentinelVa));
    WriteBytes(NextSpUc + offsetof(_IO_STACK_LOCATION, Context), &Token, sizeof(Token));
    WriteBytes(NextSpUc + offsetof(_IO_STACK_LOCATION, Control), &ControlVal, sizeof(ControlVal));

    const NTSTATUS CallStatus = h_IofCallDriver(DeviceObject, Irp);
    if (CallStatus == kStatusPending)
        h_KeWaitForSingleObject((PVOID)EvUc, nullptr, nullptr, FALSE, nullptr);

    NTSTATUS FinalStatus = CallStatus;
    NTSTATUS IrpStatus = 0;
    const bool ReadOk = ReadBytes(IrpUc + offsetof(_IRP, IoStatus.Status), &IrpStatus, sizeof(IrpStatus));
    bool WasSignaled = false;
    {
        std::lock_guard<std::mutex> Guard(gSyncCallMu);
        auto It = gSyncCallCtxs.find(Token);
        if (It != gSyncCallCtxs.end()) WasSignaled = It->second.Signaled;
    }
    if (ReadOk && (WasSignaled || CallStatus == kStatusPending)) FinalStatus = IrpStatus;
    ReleaseSyncCallRef(Token);
    return FinalStatus;
}

// 4. IoCreateFile (14 args)
NTSTATUS h_IoCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes,
    PVOID IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength, ULONG CreateFileType,
    PVOID InternalParameters, ULONG Options) {
    if (!ValidateCreateFileCommon(FileHandle, ObjectAttributes, IoStatusBlock, CreateFileType))
        return kStatusInvalidParameter;
    return h_IoCreateFileEx(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
        FileAttributes, ShareAccess, Disposition, CreateOptions, EaBuffer, EaLength,
        (void*)(uintptr_t)CreateFileType, InternalParameters, Options, nullptr);
}

// 5. IoCreateFileSpecifyDeviceObjectHint (15 args)
NTSTATUS h_IoCreateFileSpecifyDeviceObjectHint(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes, ULONG ShareAccess, ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength, ULONG CreateFileType, PVOID InternalParameters, ULONG Options, PVOID DeviceObjectHint) {
    if (!ValidateCreateFileCommon(FileHandle, ObjectAttributes, IoStatusBlock, CreateFileType))
        return kStatusInvalidParameter;
    if (DeviceObjectHint)
        Logger::Log("{GRY}\tIoCreateFileSpecifyDeviceObjectHint: ignoring hint=%p{RESET}\n", DeviceObjectHint);
    return h_IoCreateFileEx(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize,
        FileAttributes, ShareAccess, Disposition, CreateOptions, EaBuffer, EaLength,
        (void*)(uintptr_t)CreateFileType, InternalParameters, Options, nullptr);
}

// 6. IoGetStackLimits
void h_IoGetStackLimits(PULONG_PTR LowLimit, PULONG_PTR HighLimit) {
    uint64_t Low = 0, High = 0;
    QueryCurrentStackLimits(Low, High);
    if (LowLimit) WriteBytes((uint64_t)LowLimit, &Low, sizeof(Low));
    if (HighLimit) WriteBytes((uint64_t)HighLimit, &High, sizeof(High));
}

// 7. IoGetRemainingStackSize
ULONG_PTR h_IoGetRemainingStackSize() {
    uint64_t Low = 0, High = 0, Rsp = 0;
    QueryCurrentStackLimits(Low, High);
    uc_engine* Uc = GetActiveEngine();
    if (!Uc || uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) != UC_ERR_OK) return 0;
    return (Rsp > Low && Rsp <= High) ? (ULONG_PTR)(Rsp - Low) : 0;
}

// 8. IoGetActivityIdIrp
NTSTATUS h_IoGetActivityIdIrp(PVOID Irp, LPGUID Guid) {
    if (!Irp || !Guid) return kStatusInvalidParameter;
    GUID Found{};
    bool Hit = false;
    {
        std::lock_guard<std::mutex> Guard(gActivityMu);
        auto It = gIrpActivityIds.find((uint64_t)Irp);
        if (It != gIrpActivityIds.end()) { Found = It->second; Hit = true; }
    }
    if (!Hit) return kStatusNotFound;
    return WriteBytes((uint64_t)Guid, &Found, sizeof(Found)) ? kStatusSuccess : kStatusInvalidParameter;
}

// 9. IoSetActivityIdIrp
NTSTATUS h_IoSetActivityIdIrp(PVOID Irp, LPCGUID Guid) {
    if (!Irp) return kStatusInvalidParameter;
    const uint64_t IrpUc = (uint64_t)Irp;
    if (Guid) {
        GUID Val{};
        if (!ReadBytes((uint64_t)Guid, &Val, sizeof(Val))) return kStatusInvalidParameter;
        std::lock_guard<std::mutex> Guard(gActivityMu);
        gIrpActivityIds[IrpUc] = Val;
        return kStatusSuccess;
    }
    uint64_t ThreadGuidUc = 0;
    const uint64_t ThrKey = UnicornThread::GetCurrentEthreadUc();
    {
        std::lock_guard<std::mutex> Guard(gActivityMu);
        auto It = gThreadActivityIds.find(ThrKey);
        if (It != gThreadActivityIds.end()) ThreadGuidUc = It->second;
    }
    GUID ThreadGuid{};
    const bool HaveThreadGuid = ThreadGuidUc && ReadBytes(ThreadGuidUc, &ThreadGuid, sizeof(ThreadGuid));
    {
        std::lock_guard<std::mutex> Guard(gActivityMu);
        if (HaveThreadGuid) gIrpActivityIds[IrpUc] = ThreadGuid;
        else gIrpActivityIds.erase(IrpUc);
    }
    return kStatusSuccess;
}

// 10. IoAllocateActivityId
NTSTATUS h_IoAllocateActivityId(LPGUID Guid) {
    return Guid ? h_ExUuidCreate(Guid) : kStatusInvalidParameter;
}

// 11. IoSetActivityIdThread
LPCGUID h_IoSetActivityIdThread(LPCGUID ActivityId) {
    const uint64_t ThrKey = UnicornThread::GetCurrentEthreadUc();
    uint64_t Prev = 0;
    std::lock_guard<std::mutex> Guard(gActivityMu);
    auto It = gThreadActivityIds.find(ThrKey);
    if (It != gThreadActivityIds.end()) Prev = It->second;
    if (ActivityId) gThreadActivityIds[ThrKey] = (uint64_t)ActivityId;
    else gThreadActivityIds.erase(ThrKey);
    return (LPCGUID)Prev;
}

// 12. IoGetActivityIdThread
LPCGUID h_IoGetActivityIdThread() {
    const uint64_t ThrKey = UnicornThread::GetCurrentEthreadUc();
    std::lock_guard<std::mutex> Guard(gActivityMu);
    auto It = gThreadActivityIds.find(ThrKey);
    return (It != gThreadActivityIds.end()) ? (LPCGUID)It->second : nullptr;
}

// 13. IoInvalidateDeviceRelations
void h_IoInvalidateDeviceRelations(_DEVICE_OBJECT* DeviceObject, ULONG Type) {
    uint8_t Probe[4] = {};
    if (!DeviceObject || !ReadBytes((uint64_t)DeviceObject, Probe, sizeof(Probe))) return;
    Logger::Log("{GRY}\tIoInvalidateDeviceRelations: dev=%p type=%u{RESET}\n", DeviceObject, Type);
}

// 14. IoInvalidateDeviceState
void h_IoInvalidateDeviceState(_DEVICE_OBJECT* PhysicalDeviceObject) {
    uint8_t Probe[4] = {};
    if (!PhysicalDeviceObject || !ReadBytes((uint64_t)PhysicalDeviceObject, Probe, sizeof(Probe))) return;
    Logger::Log("{GRY}\tIoInvalidateDeviceState: pdo=%p{RESET}\n", PhysicalDeviceObject);
}

// 15. IoSetDeviceInterfacePropertyData
NTSTATUS h_IoSetDeviceInterfacePropertyData(PUNICODE_STRING SymbolicLinkName, PVOID PropertyKey,
    ULONG Lcid, ULONG Flags, ULONG Type, ULONG Size, PVOID Data) {
    if (!SymbolicLinkName || !PropertyKey || Flags != 0 || Size > kMaxDevIfcPropBytes)
        return kStatusInvalidParameter;
    if (Size > 0 && !Data) return kStatusInvalidParameter;

    std::wstring LinkStr;
    if (!UnicornMem::ReadGuestUnicodeString(GetActiveEngine(), (uint64_t)SymbolicLinkName, LinkStr) || LinkStr.empty())
        return kStatusInvalidParameter;
    std::array<uint8_t, kDevPropKeySize> PropKeyBytes{};
    if (!ReadBytes((uint64_t)PropertyKey, PropKeyBytes.data(), PropKeyBytes.size()))
        return kStatusInvalidParameter;
    std::vector<uint8_t> Payload;
    if (Size > 0) {
        Payload.resize(Size);
        if (!ReadBytes((uint64_t)Data, Payload.data(), Size)) return kStatusInvalidParameter;
    }

    DevIfcPropKey Key{ NormalizeDevIfcSymlink(LinkStr), PropKeyBytes, Lcid };
    const bool EraseEntry = (!Data && Size == 0);
    std::lock_guard<std::mutex> Guard(gDevIfcPropMu);
    if (EraseEntry) gDevIfcProps.erase(Key);
    else gDevIfcProps[std::move(Key)] = DevIfcPropValue{ Type, std::move(Payload) };
    return kStatusSuccess;
}

// 16. IoGetDeviceInterfacePropertyData
NTSTATUS h_IoGetDeviceInterfacePropertyData(PUNICODE_STRING SymbolicLinkName, PVOID PropertyKey,
    ULONG Lcid, ULONG Flags, ULONG Size, PVOID Data, PULONG RequiredSize, PULONG Type) {
    if (!SymbolicLinkName || !PropertyKey || !RequiredSize || !Type || Flags != 0)
        return kStatusInvalidParameter;
    if (Size > 0 && !Data) return kStatusInvalidParameter;

    std::wstring LinkStr;
    if (!UnicornMem::ReadGuestUnicodeString(GetActiveEngine(), (uint64_t)SymbolicLinkName, LinkStr) || LinkStr.empty())
        return kStatusInvalidParameter;
    std::array<uint8_t, kDevPropKeySize> PropKeyBytes{};
    if (!ReadBytes((uint64_t)PropertyKey, PropKeyBytes.data(), PropKeyBytes.size()))
        return kStatusInvalidParameter;

    DevIfcPropKey Key{ NormalizeDevIfcSymlink(LinkStr), PropKeyBytes, Lcid };
    DevIfcPropValue Entry{};
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gDevIfcPropMu);
        auto It = gDevIfcProps.find(Key);
        if (It != gDevIfcProps.end()) { Entry = It->second; Found = true; }
    }
    if (!Found) {
        ULONG ZeroVal = 0;
        WriteBytes((uint64_t)RequiredSize, &ZeroVal, sizeof(ZeroVal));
        WriteBytes((uint64_t)Type, &ZeroVal, sizeof(ZeroVal));
        return kStatusNotFound;
    }

    ULONG ReqSz = (ULONG)Entry.Data.size();
    WriteBytes((uint64_t)RequiredSize, &ReqSz, sizeof(ReqSz));
    WriteBytes((uint64_t)Type, &Entry.Type, sizeof(Entry.Type));
    if (Size < ReqSz) return kStatusBufferTooSmall;
    if (ReqSz > 0 && !WriteBytes((uint64_t)Data, Entry.Data.data(), ReqSz)) return kStatusInvalidParameter;
    return kStatusSuccess;
}

// 17-19. Forwarding wrappers
NTSTATUS h_IoCreateSymbolicLink2(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) {
    return h_IoCreateSymbolicLink(SymbolicLinkName, DeviceName);
}
LONG_PTR h_ObfReferenceObjectWithTag(PVOID Object, ULONG Tag) {
    (void)Tag;
    return h_ObfReferenceObject(Object);
}
LONG_PTR h_ObfDereferenceObjectWithTag(PVOID Object, ULONG Tag) {
    (void)Tag;
    return (LONG_PTR)h_ObfDereferenceObject(Object);
}

// 20. PsIsThreadTerminating
BOOLEAN h_PsIsThreadTerminating(PVOID Thread) {
    if (!Thread) return FALSE;
    const uint64_t ThrUc = (uint64_t)Thread;
    bool TermFromMap = false;
    {
        std::lock_guard<std::mutex> Guard(UnicornThread::ThreadLock);
        for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
            (void)Tid;
            if (Ctx && Ctx->EthreadUcAddr == ThrUc) {
                TermFromMap = Ctx->Terminated.load() || Ctx->Finished.load();
                break;
            }
        }
    }
    if (TermFromMap) return TRUE;
    uint8_t State = 0;
    if (ReadBytes(ThrUc + kKthreadStateOff, &State, sizeof(State)) && State == kKthreadStateTerminated) return TRUE;
    uint32_t ThreadFlags = 0;
    if (ReadBytes(ThrUc + kKthreadThreadFlagsOff, &ThreadFlags, sizeof(ThreadFlags)) &&
        (ThreadFlags & kKthreadFlagTerminatingMask) != 0u) return TRUE;
    return FALSE;
}

// 21. KeSetActualBasePriorityThread
LONG h_KeSetActualBasePriorityThread(PVOID Thread, LONG Priority) {
    if (!Thread) return 8;
    const uint64_t Addr = (uint64_t)Thread + kKthreadBasePriorityOff;
    int8_t OldPrio = 8;
    ReadBytes(Addr, &OldPrio, sizeof(OldPrio));
    int8_t NewPrio = (int8_t)std::clamp<LONG>(Priority, 0, 31);
    WriteBytes(Addr, &NewPrio, sizeof(NewPrio));
    return (LONG)OldPrio;
}

// 22-25. Topology, watchdog, and alignment queries
USHORT h_KeQueryHighestNodeNumber() { return 0; }

void h_KeQueryNodeActiveAffinity(USHORT NodeNumber, PVOID Affinity, PUSHORT Count) {
    uint8_t AffBuf[kGroupAffinitySize] = {};
    USHORT ActiveCount = 0;
    if (NodeNumber == 0) {
        KAFFINITY Mask = h_KeQueryActiveProcessors();
        memcpy(AffBuf, &Mask, sizeof(Mask));
        for (uint64_t Bits = (uint64_t)Mask; Bits; Bits &= (Bits - 1ULL)) ActiveCount++;
    }
    if (Affinity) WriteBytes((uint64_t)Affinity, AffBuf, sizeof(AffBuf));
    if (Count) WriteBytes((uint64_t)Count, &ActiveCount, sizeof(ActiveCount));
}

NTSTATUS h_KeQueryDpcWatchdogInformation(PVOID WatchdogInformation) {
    if (!WatchdogInformation) return kStatusInvalidParameter;
    uint8_t ZeroInfo[kDpcWatchdogInfoSize] = {};
    return WriteBytes((uint64_t)WatchdogInformation, ZeroInfo, sizeof(ZeroInfo))
        ? kStatusSuccess : kStatusInvalidParameter;
}

ULONG h_KeGetRecommendedSharedDataAlignment() { return 64u; }

} // namespace

namespace IoDriverExt {

void RegisterExports() {
    Provider::AddFuncImpl("IoAllocateDriverObjectExtension", h_IoAllocateDriverObjectExtension);
    Provider::AddFuncImpl("IoGetDriverObjectExtension", h_IoGetDriverObjectExtension);
    Provider::AddFuncImpl("IoSynchronousCallDriver", h_IoSynchronousCallDriver);
    Provider::AddFuncImpl("IoCreateFile", h_IoCreateFile);
    Provider::AddFuncImpl("IoCreateFileSpecifyDeviceObjectHint", h_IoCreateFileSpecifyDeviceObjectHint);
    Provider::AddFuncImpl("IoGetStackLimits", h_IoGetStackLimits);
    Provider::AddFuncImpl("IoGetRemainingStackSize", h_IoGetRemainingStackSize);
    Provider::AddFuncImpl("IoGetActivityIdIrp", h_IoGetActivityIdIrp);
    Provider::AddFuncImpl("IoSetActivityIdIrp", h_IoSetActivityIdIrp);
    Provider::AddFuncImpl("IoAllocateActivityId", h_IoAllocateActivityId);
    Provider::AddFuncImpl("IoSetActivityIdThread", h_IoSetActivityIdThread);
    Provider::AddFuncImpl("IoGetActivityIdThread", h_IoGetActivityIdThread);
    Provider::AddFuncImpl("IoInvalidateDeviceRelations", h_IoInvalidateDeviceRelations);
    Provider::AddFuncImpl("IoInvalidateDeviceState", h_IoInvalidateDeviceState);
    Provider::AddFuncImpl("IoSetDeviceInterfacePropertyData", h_IoSetDeviceInterfacePropertyData);
    Provider::AddFuncImpl("IoGetDeviceInterfacePropertyData", h_IoGetDeviceInterfacePropertyData);
    Provider::AddFuncImpl("IoCreateSymbolicLink2", h_IoCreateSymbolicLink2);
    Provider::AddFuncImpl("ObfReferenceObjectWithTag", h_ObfReferenceObjectWithTag);
    Provider::AddFuncImpl("ObfDereferenceObjectWithTag", h_ObfDereferenceObjectWithTag);
    Provider::AddFuncImpl("PsIsThreadTerminating", h_PsIsThreadTerminating);
    Provider::AddFuncImpl("KeSetActualBasePriorityThread", h_KeSetActualBasePriorityThread);
    Provider::AddFuncImpl("KeQueryHighestNodeNumber", h_KeQueryHighestNodeNumber);
    Provider::AddFuncImpl("KeQueryNodeActiveAffinity", h_KeQueryNodeActiveAffinity);
    Provider::AddFuncImpl("KeQueryDpcWatchdogInformation", h_KeQueryDpcWatchdogInformation);
    Provider::AddFuncImpl("KeGetRecommendedSharedDataAlignment", h_KeGetRecommendedSharedDataAlignment);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gDrvExtMu);
        gDriverExts.clear();
        gDriverExtChainHeads.clear();
    }
    std::vector<uint64_t> OrphanEvUcs;
    {
        std::lock_guard<std::mutex> Guard(gSyncCallMu);
        OrphanEvUcs.reserve(gSyncCallCtxs.size());
        for (const auto& [Tok, Ctx] : gSyncCallCtxs) {
            (void)Tok;
            if (Ctx.EvUc) OrphanEvUcs.push_back(Ctx.EvUc);
        }
        gSyncCallCtxs.clear();
    }
    for (uint64_t EvUc : OrphanEvUcs) {
        uintptr_t EvH = HandleManager::RemoveMap(EvUc);
        CloseOwnedEventHandle(EvH);
    }
    {
        std::lock_guard<std::mutex> Guard(gActivityMu);
        gIrpActivityIds.clear();
        gThreadActivityIds.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gDevIfcPropMu);
        gDevIfcProps.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gSyncCallSentinelMu);
        gSyncCallCompletionSentinel = 0;
    }
}

} // namespace IoDriverExt
