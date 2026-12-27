#include "include/common.h"
#include "api/etw/io_wmi_power.h"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace {

constexpr NTSTATUS kStatusWmiInstanceNotFound = (NTSTATUS)0xC0000297L;
constexpr NTSTATUS kStatusNotSupported = (NTSTATUS)0xC00000BBL;

// Leaf mutex: never held across pool alloc/free or guest memory I/O.
std::mutex gWmiPoMu;
uint64_t gNextWmiInstanceId = 1ULL;
uint64_t gNextPowerReqHandle = 0x5052455100000001ULL;
uint64_t gNextSysStateHandle = 0x5353544100000001ULL;
uint64_t gNextIdleCounter = 0x49444C4500000001ULL;

struct PowerReqEntry {
    uint64_t DeviceObject;
    uint32_t ActiveCounts[4];
};

std::unordered_map<uint64_t, PowerReqEntry> gPowerRequests;
std::unordered_set<uint64_t> gSysStates;
std::unordered_set<uint64_t> gIdleCounters;
std::unordered_map<uint64_t, bool> gSystemWakeDevices;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

// ---------- WMI (9 exports) ----------

NTSTATUS h_IoWMIAllocateInstanceIds(LPCGUID Guid, ULONG InstanceCount, PULONG FirstInstanceId) {
    (void)Guid;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !FirstInstanceId) return STATUS_INVALID_PARAMETER;
    ULONG First = 0;
    {
        std::lock_guard<std::mutex> G(gWmiPoMu);
        First = (ULONG)gNextWmiInstanceId;
        gNextWmiInstanceId += (InstanceCount ? InstanceCount : 1u);
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)FirstInstanceId, &First, sizeof(First))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_IoWMIDeviceObjectToInstanceName(PVOID DataBlockObject, PVOID DeviceObject, PUNICODE_STRING InstanceName) {
    (void)DataBlockObject;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !DeviceObject || !InstanceName) return STATUS_INVALID_PARAMETER;
    wchar_t Buf[64] = {};
    swprintf_s(Buf, L"KevlarWmiInst_%llX", (unsigned long long)DeviceObject);
    size_t CharLen = wcslen(Buf);
    USHORT ByteLen = (USHORT)(CharLen * sizeof(wchar_t));
    USHORT MaxLen = (USHORT)((CharLen + 1u) * sizeof(wchar_t));
    uint64_t StrUc = UnicornMem::AllocatePoolWithTag(Uc, MaxLen, 'nIMW');
    if (!StrUc) return STATUS_INSUFFICIENT_RESOURCES;
    if (!UnicornMem::WriteGuestBytes(Uc, StrUc, Buf, MaxLen)) {
        UnicornMem::FreePool(Uc, StrUc);
        return STATUS_INVALID_PARAMETER;
    }
    UNICODE_STRING Us{};
    Us.Length = ByteLen;
    Us.MaximumLength = MaxLen;
    Us.Buffer = (PWSTR)StrUc;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)InstanceName, &Us, sizeof(Us))) {
        UnicornMem::FreePool(Uc, StrUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

ULONG h_IoWMIDeviceObjectToProviderId(PVOID DeviceObject) {
    uint64_t V = (uint64_t)DeviceObject;
    return (ULONG)((V ^ (V >> 32)) & 0xFFFFFFFFu);
}

NTSTATUS h_IoWMIExecuteMethod(
    PVOID DataBlockObject,
    PUNICODE_STRING InstanceName,
    ULONG MethodId,
    ULONG InBufferSize,
    PULONG OutBufferSize,
    PUCHAR InOutBuffer) {
    (void)DataBlockObject;
    (void)InstanceName;
    (void)MethodId;
    (void)InBufferSize;
    (void)InOutBuffer;
    uc_engine* Uc = CurrentUc();
    if (OutBufferSize && Uc) {
        ULONG Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBufferSize, &Z, sizeof(Z));
    }
    return kStatusWmiInstanceNotFound;
}

NTSTATUS h_IoWMIQueryAllDataMultiple(PVOID DataBlockObjectList, ULONG ObjectCount, PULONG InOutBufferSize, PVOID OutBuffer) {
    (void)DataBlockObjectList;
    (void)ObjectCount;
    (void)OutBuffer;
    uc_engine* Uc = CurrentUc();
    if (InOutBufferSize && Uc) {
        ULONG Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)InOutBufferSize, &Z, sizeof(Z));
    }
    return kStatusWmiInstanceNotFound;
}

NTSTATUS h_IoWMIQuerySingleInstanceMultiple(PVOID DataBlockObjectList, PUNICODE_STRING InstanceNames, ULONG ObjectCount, PULONG InOutBufferSize, PVOID OutBuffer) {
    (void)DataBlockObjectList;
    (void)InstanceNames;
    (void)ObjectCount;
    (void)OutBuffer;
    uc_engine* Uc = CurrentUc();
    if (InOutBufferSize && Uc) {
        ULONG Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)InOutBufferSize, &Z, sizeof(Z));
    }
    return kStatusWmiInstanceNotFound;
}

NTSTATUS h_IoWMISetSingleInstance(PVOID DataBlockObject, PUNICODE_STRING InstanceName, ULONG Version, ULONG ValueBufferSize, PVOID ValueBuffer) {
    (void)DataBlockObject; (void)InstanceName; (void)Version; (void)ValueBufferSize; (void)ValueBuffer;
    return kStatusWmiInstanceNotFound;
}

NTSTATUS h_IoWMISetSingleItem(PVOID DataBlockObject, PUNICODE_STRING InstanceName, ULONG DataItemId, ULONG Version, ULONG ValueBufferSize, PVOID ValueBuffer) {
    (void)DataBlockObject; (void)InstanceName; (void)DataItemId; (void)Version; (void)ValueBufferSize; (void)ValueBuffer;
    return kStatusWmiInstanceNotFound;
}

NTSTATUS h_IoWMISuggestInstanceName(PVOID PhysicalDeviceObject, PUNICODE_STRING SymbolicLinkName, BOOLEAN CombineNames, PUNICODE_STRING SuggestedInstanceName) {
    (void)PhysicalDeviceObject; (void)SymbolicLinkName; (void)CombineNames;
    return h_IoWMIDeviceObjectToInstanceName(nullptr, PhysicalDeviceObject ? PhysicalDeviceObject : (PVOID)1ULL, SuggestedInstanceName);
}

// ---------- Power Requests, System State, Idle & PoFx (19 exports) ----------

NTSTATUS h_PoCreatePowerRequest(PVOID* PowerRequest, PVOID DeviceObject, PVOID Context) {
    (void)Context;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !PowerRequest) return STATUS_INVALID_PARAMETER;
    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> G(gWmiPoMu);
        Handle = gNextPowerReqHandle++;
        PowerReqEntry E{};
        E.DeviceObject = (uint64_t)DeviceObject;
        gPowerRequests[Handle] = E;
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)PowerRequest, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> G(gWmiPoMu);
        gPowerRequests.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_PoSetPowerRequest(PVOID PowerRequest, ULONG Type) {
    uint64_t H = (uint64_t)PowerRequest;
    if (!H || Type >= 4u) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    auto It = gPowerRequests.find(H);
    if (It == gPowerRequests.end()) return (NTSTATUS)0xC0000008L;
    It->second.ActiveCounts[Type]++;
    return STATUS_SUCCESS;
}

NTSTATUS h_PoClearPowerRequest(PVOID PowerRequest, ULONG Type) {
    uint64_t H = (uint64_t)PowerRequest;
    if (!H || Type >= 4u) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    auto It = gPowerRequests.find(H);
    if (It == gPowerRequests.end()) return (NTSTATUS)0xC0000008L;
    if (It->second.ActiveCounts[Type] > 0) It->second.ActiveCounts[Type]--;
    return STATUS_SUCCESS;
}

void h_PoDeletePowerRequest(PVOID PowerRequest) {
    uint64_t H = (uint64_t)PowerRequest;
    if (!H) return;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    gPowerRequests.erase(H);
}

PVOID h_PoRegisterSystemState(PVOID StateHandle, ULONG Flags) {
    (void)Flags;
    uint64_t H = (uint64_t)StateHandle;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    if (H && gSysStates.count(H)) return (PVOID)H;
    H = gNextSysStateHandle++;
    gSysStates.insert(H);
    return (PVOID)H;
}

void h_PoSetSystemState(ULONG Flags) {
    (void)Flags;
}

void h_PoUnregisterSystemState(PVOID StateHandle) {
    uint64_t H = (uint64_t)StateHandle;
    if (!H) return;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    gSysStates.erase(H);
}

PVOID h_PoRegisterDeviceForIdleDetection(PVOID DeviceObject, ULONG ConservationIdleTime, ULONG PerformanceIdleTime, ULONG State) {
    (void)DeviceObject; (void)ConservationIdleTime; (void)PerformanceIdleTime; (void)State;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gWmiPoMu);
        H = gNextIdleCounter++;
        gIdleCounters.insert(H);
    }
    return (PVOID)H;
}

void h_PoStartDeviceBusy(PULONG IdlePointer) {
    (void)IdlePointer;
}

void h_PoEndDeviceBusy(PULONG IdlePointer) {
    (void)IdlePointer;
}

void h_PoSetDeviceBusyEx(PULONG IdlePointer) {
    (void)IdlePointer;
}

BOOLEAN h_PoGetSystemWake(PVOID Irp) {
    uint64_t Key = (uint64_t)Irp;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    auto It = gSystemWakeDevices.find(Key);
    return (It != gSystemWakeDevices.end() && It->second) ? TRUE : FALSE;
}

void h_PoSetSystemWake(PVOID Irp) {
    uint64_t Key = (uint64_t)Irp;
    if (!Key) return;
    std::lock_guard<std::mutex> G(gWmiPoMu);
    gSystemWakeDevices[Key] = true;
}

BOOLEAN h_PoQueryWatchdogTime(PVOID Pdo, PULONG SecondsRemaining) {
    (void)Pdo;
    uc_engine* Uc = CurrentUc();
    if (SecondsRemaining && Uc) {
        ULONG Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecondsRemaining, &Z, sizeof(Z));
    }
    return FALSE;
}

void h_PoFxCompleteDevicePowerNotRequired(PVOID Handle) {
    (void)Handle;
}

void h_PoFxNotifySurprisePowerOn(PVOID Pdo) {
    (void)Pdo;
}

NTSTATUS h_PoFxPowerControl(
    PVOID Handle,
    LPCGUID PowerControlCode,
    PVOID InBuffer,
    SIZE_T InBufferSize,
    PVOID OutBuffer,
    SIZE_T OutBufferSize,
    PSIZE_T BytesReturned) {
    (void)Handle; (void)PowerControlCode; (void)InBuffer; (void)InBufferSize; (void)OutBuffer; (void)OutBufferSize;
    uc_engine* Uc = CurrentUc();
    if (BytesReturned && Uc) {
        SIZE_T Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BytesReturned, &Z, sizeof(Z));
    }
    return kStatusNotSupported;
}

void h_PoFxSetComponentWake(PVOID Handle, ULONG Component, BOOLEAN WakeHint) {
    (void)Handle; (void)Component; (void)WakeHint;
}

void h_PoFxSetDeviceIdleTimeout(PVOID Handle, ULONGLONG IdleTimeout) {
    (void)Handle; (void)IdleTimeout;
}

} // namespace

namespace IoWmiPower {

void RegisterExports() {
    Provider::AddFuncImpl("IoWMIAllocateInstanceIds", h_IoWMIAllocateInstanceIds);
    Provider::AddFuncImpl("IoWMIDeviceObjectToInstanceName", h_IoWMIDeviceObjectToInstanceName);
    Provider::AddFuncImpl("IoWMIDeviceObjectToProviderId", h_IoWMIDeviceObjectToProviderId);
    Provider::AddFuncImpl("IoWMIExecuteMethod", h_IoWMIExecuteMethod);
    Provider::AddFuncImpl("IoWMIQueryAllDataMultiple", h_IoWMIQueryAllDataMultiple);
    Provider::AddFuncImpl("IoWMIQuerySingleInstanceMultiple", h_IoWMIQuerySingleInstanceMultiple);
    Provider::AddFuncImpl("IoWMISetSingleInstance", h_IoWMISetSingleInstance);
    Provider::AddFuncImpl("IoWMISetSingleItem", h_IoWMISetSingleItem);
    Provider::AddFuncImpl("IoWMISuggestInstanceName", h_IoWMISuggestInstanceName);

    Provider::AddFuncImpl("PoCreatePowerRequest", h_PoCreatePowerRequest);
    Provider::AddFuncImpl("PoSetPowerRequest", h_PoSetPowerRequest);
    Provider::AddFuncImpl("PoClearPowerRequest", h_PoClearPowerRequest);
    Provider::AddFuncImpl("PoDeletePowerRequest", h_PoDeletePowerRequest);
    Provider::AddFuncImpl("PoRegisterSystemState", h_PoRegisterSystemState);
    Provider::AddFuncImpl("PoSetSystemState", h_PoSetSystemState);
    Provider::AddFuncImpl("PoUnregisterSystemState", h_PoUnregisterSystemState);
    Provider::AddFuncImpl("PoRegisterDeviceForIdleDetection", h_PoRegisterDeviceForIdleDetection);
    Provider::AddFuncImpl("PoStartDeviceBusy", h_PoStartDeviceBusy);
    Provider::AddFuncImpl("PoEndDeviceBusy", h_PoEndDeviceBusy);
    Provider::AddFuncImpl("PoSetDeviceBusyEx", h_PoSetDeviceBusyEx);
    Provider::AddFuncImpl("PoGetSystemWake", h_PoGetSystemWake);
    Provider::AddFuncImpl("PoSetSystemWake", h_PoSetSystemWake);
    Provider::AddFuncImpl("PoQueryWatchdogTime", h_PoQueryWatchdogTime);
    Provider::AddFuncImpl("PoFxCompleteDevicePowerNotRequired", h_PoFxCompleteDevicePowerNotRequired);
    Provider::AddFuncImpl("PoFxNotifySurprisePowerOn", h_PoFxNotifySurprisePowerOn);
    Provider::AddFuncImpl("PoFxPowerControl", h_PoFxPowerControl);
    Provider::AddFuncImpl("PoFxSetComponentWake", h_PoFxSetComponentWake);
    Provider::AddFuncImpl("PoFxSetDeviceIdleTimeout", h_PoFxSetDeviceIdleTimeout);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gWmiPoMu);
    gNextWmiInstanceId = 1ULL;
    gNextPowerReqHandle = 0x5052455100000001ULL;
    gNextSysStateHandle = 0x5353544100000001ULL;
    gNextIdleCounter = 0x49444C4500000001ULL;
    gPowerRequests.clear();
    gSysStates.clear();
    gIdleCounters.clear();
    gSystemWakeDevices.clear();
}

} // namespace IoWmiPower
