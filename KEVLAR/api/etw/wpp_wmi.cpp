#include "include/common.h"
#include "api/etw/wpp_wmi.h"
#include "api/io/io_device.h"
#include "core/exec/timing_spoof.h"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint64_t kDefaultWppLogHandle = 0x5750500000000001ULL;
constexpr size_t kMaxWppRingEntries = 64u, kMaxWppEntryBytes = 256u, kMaxWppIdentifierBytes = 64u;
constexpr uint32_t kMaxWppWriteLength = 4096u, kMaxWppWmiRateLogs = 64u;
constexpr uint32_t kIrpProcessed = 0u, kIrpNotWmi = 2u;
constexpr uint32_t kWnodeFlagSingleInstance = 0x00000002u, kWnodeFlagTooSmall = 0x00000020u;
constexpr uint32_t kWmiRegActionRegister = 1u, kWmiRegActionDeregister = 2u, kWmiRegActionReregister = 3u, kWmiRegActionUpdateGuids = 4u;

struct WppLogState { uint64_t DriverObjUc = 0; uint32_t Tag = 'LppW'; std::string Identifier; std::deque<std::vector<uint8_t>> Ring; };
struct WmiNotifyEntry { uint64_t CallbackUc = 0; uint64_t ContextUc = 0; };

// Leaf mutexes: never invoke guest callbacks, allocate/free pool, call h_IofCompleteRequest,
// or acquire PoolLock/EngineLock while held.
std::mutex gWppMu;
std::unordered_map<uint64_t, WppLogState> gWppLogs;
uint64_t gNextWppLogHandle = 0x5750500000000002ULL;

std::mutex gWmiMetaMu;
std::unordered_set<uint64_t> gWmiRegisteredDevices;
std::unordered_map<uint64_t, WmiNotifyEntry> gWmiNotifyCallbacks;

std::atomic<uint32_t> gWppLogPrints{0};
std::atomic<uint32_t> gWmiLogPrints{0};

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedPoolAllocationBase(uint64_t UcAddr) {
    if (!UcAddr) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(UcAddr);
    return (It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr);
}

template <typename F>
void RegisterWithModule(const char* ModPrefix, const char* FnName, F Fn) {
    Provider::AddFuncImpl(FnName, Fn);
    std::string Qual = std::string(ModPrefix) + "!" + FnName;
    Provider::AddFuncImpl(Qual.c_str(), Fn);
}

std::string SanitizeAscii(const char* Raw, size_t Len) {
    std::string Out;
    Out.reserve(Len);
    for (size_t I = 0; I < Len; ++I) {
        uint8_t C = (uint8_t)Raw[I];
        Out.push_back((C >= 0x20u && C <= 0x7Eu) ? (char)C : '?');
    }
    return Out;
}

void EnsureDefaultLogLocked() {
    if (gWppLogs.find(kDefaultWppLogHandle) == gWppLogs.end()) {
        WppLogState DefaultState{};
        DefaultState.Identifier = "Default";
        gWppLogs.emplace(kDefaultWppLogHandle, std::move(DefaultState));
    }
}

void AppendRingLocked(WppLogState& State, const uint8_t* Data, size_t Size) {
    size_t Clamped = (std::min)(Size, kMaxWppEntryBytes);
    std::vector<uint8_t> Entry(Data, Data + Clamped);
    if (State.Ring.size() >= kMaxWppRingEntries) State.Ring.pop_front();
    State.Ring.push_back(std::move(Entry));
}

bool ReadSafeAsciiString(uc_engine* Uc, uint64_t Va, size_t MaxBytes, std::string& Out) {
    Out.clear();
    if (!Va) return false;
    char Raw[kMaxWppIdentifierBytes + 1] = {};
    size_t Limit = (std::min)(MaxBytes, kMaxWppIdentifierBytes);
    for (size_t I = 0; I <= Limit; ++I) {
        if (Va + I < Va) return false;
        uint8_t B = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, Va + I, &B, 1)) return false;
        if (B == 0) { Out = SanitizeAscii(Raw, I); return true; }
        if (I == Limit) return false;
        Raw[I] = (char)B;
    }
    return false;
}

void RecordWppTraceEntry(uint64_t LoggerHandle, uint8_t Level, uint32_t Flags, const GUID* MessageGuid, uint16_t MessageNumber) {
    uint64_t Target = LoggerHandle ? LoggerHandle : kDefaultWppLogHandle;
    GUID G{};
    if (MessageGuid) UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)MessageGuid, &G, sizeof(G));
    uint8_t Rec[24] = {};
    Rec[0] = Level;
    memcpy(Rec + 2, &MessageNumber, sizeof(MessageNumber));
    memcpy(Rec + 4, &Flags, sizeof(Flags));
    memcpy(Rec + 8, &G, sizeof(G));
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        auto It = gWppLogs.find(Target);
        if (It == gWppLogs.end()) It = gWppLogs.find(kDefaultWppLogHandle);
        if (It != gWppLogs.end()) AppendRingLocked(It->second, Rec, sizeof(Rec));
    }
    if (gWppLogPrints.fetch_add(1, std::memory_order_relaxed) < kMaxWppWmiRateLogs) {
        Logger::Log("{GRY}\tWppAutoLogTrace: log=0x%llx lvl=%u flags=0x%x msg=%u{RESET}\n",
            (unsigned long long)Target, (unsigned)Level, Flags, (unsigned)MessageNumber);
    }
}

// ---------- wpprecorder.sys (18 exports) ----------

NTSTATUS h_WppAutoLogStart(uint64_t* LoggerHandle, PVOID DriverObject, PVOID RegistryPath) {
    (void)RegistryPath;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        auto& Def = gWppLogs[kDefaultWppLogHandle];
        if (!Def.DriverObjUc && DriverObject) Def.DriverObjUc = (uint64_t)DriverObject;
    }
    if (LoggerHandle) {
        uint64_t H = kDefaultWppLogHandle;
        if (!UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)LoggerHandle, &H, sizeof(H)))
            return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_WppAutoLogStop(uint64_t LoggerHandle) {
    std::lock_guard<std::mutex> Guard(gWppMu);
    if (LoggerHandle && LoggerHandle != kDefaultWppLogHandle) gWppLogs.erase(LoggerHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_WppAutoLogTrace(uint64_t LoggerHandle, uint8_t Level, uint32_t Flags, const GUID* MessageGuid, uint16_t MessageNumber) {
    RecordWppTraceEntry(LoggerHandle, Level, Flags, MessageGuid, MessageNumber);
    return STATUS_SUCCESS;
}

NTSTATUS h_WppAutoLogTraceVa(uint64_t LoggerHandle, uint8_t Level, uint32_t Flags, const GUID* MessageGuid, uint16_t MessageNumber, uint64_t VaList) {
    (void)VaList;
    RecordWppTraceEntry(LoggerHandle, Level, Flags, MessageGuid, MessageNumber);
    return STATUS_SUCCESS;
}

NTSTATUS h_WppAutoLogCreate(PVOID DriverObject, uint64_t* LoggerHandle) {
    if (!LoggerHandle) return STATUS_INVALID_PARAMETER;
    uint64_t NewHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        NewHandle = gNextWppLogHandle++;
        WppLogState State{};
        State.DriverObjUc = (uint64_t)DriverObject;
        gWppLogs.emplace(NewHandle, std::move(State));
    }
    if (!UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)LoggerHandle, &NewHandle, sizeof(NewHandle))) {
        std::lock_guard<std::mutex> Guard(gWppMu);
        gWppLogs.erase(NewHandle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

void h_WppAutoLogDelete(uint64_t LoggerHandle) {
    std::lock_guard<std::mutex> Guard(gWppMu);
    if (LoggerHandle && LoggerHandle != kDefaultWppLogHandle) gWppLogs.erase(LoggerHandle);
}

NTSTATUS h_WppAutoLogWrite(uint64_t LoggerHandle, const void* Buffer, uint32_t Length) {
    if (Length > kMaxWppWriteLength || (Length > 0 && !Buffer)) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Data;
    if (Length > 0) {
        Data.resize(Length);
        if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)Buffer, Data.data(), Length))
            return STATUS_INVALID_PARAMETER;
    }
    uint64_t Target = LoggerHandle ? LoggerHandle : kDefaultWppLogHandle;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        auto It = gWppLogs.find(Target);
        if (It != gWppLogs.end()) {
            Found = true;
            if (!Data.empty()) AppendRingLocked(It->second, Data.data(), Data.size());
        }
    }
    return Found ? STATUS_SUCCESS : (NTSTATUS)0xC0000008L;
}

NTSTATUS h_WppAutoLogSetTag(uint64_t LoggerHandle, uint32_t Tag) {
    uint64_t Target = LoggerHandle ? LoggerHandle : kDefaultWppLogHandle;
    std::lock_guard<std::mutex> Guard(gWppMu);
    EnsureDefaultLogLocked();
    auto It = gWppLogs.find(Target);
    if (It == gWppLogs.end()) return (NTSTATUS)0xC0000008L;
    It->second.Tag = Tag;
    return STATUS_SUCCESS;
}

uint64_t h_WppAutoLogGetDefaultHandle() {
    std::lock_guard<std::mutex> Guard(gWppMu);
    EnsureDefaultLogLocked();
    return kDefaultWppLogHandle;
}

NTSTATUS h_imp_WppRecorderReplay(PVOID DriverObject, uint64_t LoggerHandle, const GUID* MessageGuid, uint32_t MessageId) {
    (void)DriverObject;
    RecordWppTraceEntry(LoggerHandle, 0, 0, MessageGuid, (uint16_t)MessageId);
    return STATUS_SUCCESS;
}

NTSTATUS h_imp_WppRecorderLogCreate(PVOID DriverObject, const void* CreateParams, uint64_t* RecorderLog) {
    if (!RecorderLog) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint32_t Tag = 'LppW';
    std::string Ident;
    if (CreateParams) {
        uint8_t ParamsBuf[0x24] = {};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)CreateParams, ParamsBuf, 4)) {
            uint32_t ParamSize = 0;
            memcpy(&ParamSize, ParamsBuf, 4);
            if (ParamSize >= 8) UnicornMem::ReadGuestBytes(Uc, (uint64_t)CreateParams + 4, &Tag, 4);
            if (ParamSize >= 0x20 && UnicornMem::ReadGuestBytes(Uc, (uint64_t)CreateParams + 0x10, ParamsBuf + 0x10, 16)) {
                size_t Len = strnlen((const char*)(ParamsBuf + 0x10), 16);
                Ident = SanitizeAscii((const char*)(ParamsBuf + 0x10), Len);
            }
        }
    }
    uint64_t NewHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        NewHandle = gNextWppLogHandle++;
        WppLogState State{};
        State.DriverObjUc = (uint64_t)DriverObject;
        State.Tag = Tag;
        State.Identifier = std::move(Ident);
        gWppLogs.emplace(NewHandle, std::move(State));
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)RecorderLog, &NewHandle, sizeof(NewHandle))) {
        std::lock_guard<std::mutex> Guard(gWppMu);
        gWppLogs.erase(NewHandle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

void h_imp_WppRecorderLogDelete(uint64_t RecorderLog) { h_WppAutoLogDelete(RecorderLog); }

NTSTATUS h_imp_WppRecorderLogDumpLiveData(uint64_t RecorderLog, uint64_t* OutBuffer, uint32_t* OutSize, const GUID* Guid) {
    (void)Guid;
    if (!OutBuffer || !OutSize) return STATUS_INVALID_PARAMETER;
    uint64_t Target = RecorderLog ? RecorderLog : kDefaultWppLogHandle;
    std::vector<uint8_t> Dump;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        auto It = gWppLogs.find(Target);
        if (It != gWppLogs.end()) {
            Found = true;
            for (const auto& Entry : It->second.Ring) {
                uint32_t Sz = (uint32_t)Entry.size();
                size_t Pos = Dump.size();
                Dump.resize(Pos + sizeof(Sz) + Entry.size());
                memcpy(Dump.data() + Pos, &Sz, sizeof(Sz));
                if (!Entry.empty()) memcpy(Dump.data() + Pos + sizeof(Sz), Entry.data(), Entry.size());
            }
        }
    }
    if (!Found) return (NTSTATUS)0xC0000008L;
    uc_engine* Uc = CurrentUc();
    uint64_t BufUc = 0;
    uint32_t BufSize = (uint32_t)Dump.size();
    if (!Dump.empty()) {
        BufUc = UnicornMem::AllocatePoolWithTag(Uc, Dump.size(), 'ppWK');
        if (!BufUc) return (NTSTATUS)0xC000009AL;
        if (!UnicornMem::WriteGuestBytes(Uc, BufUc, Dump.data(), Dump.size())) {
            UnicornMem::FreePool(Uc, BufUc);
            return STATUS_INVALID_PARAMETER;
        }
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBuffer, &BufUc, sizeof(BufUc)) ||
        !UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutSize, &BufSize, sizeof(BufSize))) {
        if (IsOwnedPoolAllocationBase(BufUc)) UnicornMem::FreePool(Uc, BufUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

uint64_t h_imp_WppRecorderLogGetDefault() { return h_WppAutoLogGetDefaultHandle(); }

NTSTATUS h_imp_WppRecorderLogSetIdentifier(uint64_t RecorderLog, const char* LogIdentifier) {
    if (!LogIdentifier) return STATUS_INVALID_PARAMETER;
    std::string Ident;
    if (!ReadSafeAsciiString(CurrentUc(), (uint64_t)LogIdentifier, kMaxWppIdentifierBytes, Ident))
        return STATUS_INVALID_PARAMETER;
    uint64_t Target = RecorderLog ? RecorderLog : kDefaultWppLogHandle;
    std::lock_guard<std::mutex> Guard(gWppMu);
    EnsureDefaultLogLocked();
    auto It = gWppLogs.find(Target);
    if (It == gWppLogs.end()) return (NTSTATUS)0xC0000008L;
    It->second.Identifier = std::move(Ident);
    return STATUS_SUCCESS;
}

NTSTATUS h_imp_WppRecorderConfigure(const void* ConfigureParams) {
    if (ConfigureParams) {
        uint32_t Size = 0;
        if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)ConfigureParams, &Size, sizeof(Size)))
            return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

BOOLEAN h_imp_WppRecorderIsDefaultLogAvailable() { return TRUE; }

NTSTATUS h_imp_WppRecorderGetTriageInfo(void* TriageInfo) {
    if (!TriageInfo) return STATUS_INVALID_PARAMETER;
    uint32_t EntryCount = 0;
    {
        std::lock_guard<std::mutex> Guard(gWppMu);
        EnsureDefaultLogLocked();
        EntryCount = (uint32_t)gWppLogs[kDefaultWppLogHandle].Ring.size();
    }
    struct GuestTriageInfo { uint32_t Version; uint32_t EntryCount; uint64_t DefaultLogHandle; uint64_t Reserved; } Info{ 1u, EntryCount, kDefaultWppLogHandle, 0ULL };
    return UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)TriageInfo, &Info, sizeof(Info)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- wmilib.sys (3 exports) ----------

NTSTATUS h_WmiSystemControl(PVOID WmiLibInfo, PVOID DeviceObject, PVOID Irp, uint32_t* IrpDisposition) {
    (void)WmiLibInfo; (void)DeviceObject;
    if (!Irp || !IrpDisposition) return STATUS_INVALID_PARAMETER;
    auto* HostIrp = (_IRP*)UcPtr((_IRP*)Irp);
    if (!HostIrp) return STATUS_INVALID_PARAMETER;
    auto* Sp = HostIrp->Tail.Overlay.CurrentStackLocation
        ? (_IO_STACK_LOCATION*)UcPtr(HostIrp->Tail.Overlay.CurrentStackLocation) : nullptr;
    if (!Sp) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (Sp->MajorFunction != 0x17u || Sp->MinorFunction > 0x0Bu) {
        uint32_t Disp = kIrpNotWmi;
        return UnicornMem::WriteGuestBytes(Uc, (uint64_t)IrpDisposition, &Disp, sizeof(Disp)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    NTSTATUS Status = STATUS_WMI_GUID_NOT_FOUND;
    switch (Sp->MinorFunction) {
    case 0x04u: case 0x05u: case 0x06u: case 0x07u: case 0x08u: case 0x0Bu:
        Status = STATUS_SUCCESS; break;
    case 0x00u: case 0x01u: default:
        Status = STATUS_WMI_GUID_NOT_FOUND; break;
    }
    uint32_t Disp = kIrpProcessed;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)IrpDisposition, &Disp, sizeof(Disp)))
        return STATUS_INVALID_PARAMETER;
    HostIrp->IoStatus.Status = Status;
    HostIrp->IoStatus.Information = 0;
    h_IofCompleteRequest(Irp, 0);
    return Status;
}

NTSTATUS h_WmiCompleteRequest(PVOID DeviceObject, PVOID Irp, NTSTATUS Status, uint32_t BufferUsed, CCHAR PriorityBoost) {
    (void)DeviceObject;
    if (!Irp) return STATUS_INVALID_PARAMETER;
    auto* HostIrp = (_IRP*)UcPtr((_IRP*)Irp);
    if (!HostIrp) return STATUS_INVALID_PARAMETER;
    HostIrp->IoStatus.Status = Status;
    HostIrp->IoStatus.Information = BufferUsed;
    h_IofCompleteRequest(Irp, PriorityBoost);
    return Status;
}

NTSTATUS h_WmiFireEvent(PVOID DeviceObject, LPCGUID Guid, uint32_t InstanceIndex, uint32_t EventDataSize, PVOID EventData) {
    (void)DeviceObject;
    if (!Guid || (EventDataSize > 0 && !EventData)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    GUID G{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Guid, &G, sizeof(G))) return STATUS_INVALID_PARAMETER;
    if (gWmiLogPrints.fetch_add(1, std::memory_order_relaxed) < kMaxWppWmiRateLogs) {
        Logger::Log("{GRY}\tWmiFireEvent: {%08lX-%04hX-%04hX} idx=%u size=%u{RESET}\n",
            G.Data1, G.Data2, G.Data3, InstanceIndex, EventDataSize);
    }
    if (EventData && IsOwnedPoolAllocationBase((uint64_t)EventData)) {
        UnicornMem::FreePool(Uc, (uint64_t)EventData);
    }
    return STATUS_SUCCESS;
}

// ---------- ntoskrnl.exe WMI exports (7 new) ----------

NTSTATUS h_IoWMIRegistrationControl(PVOID DeviceObject, uint32_t Action) {
    if (!DeviceObject) return STATUS_INVALID_PARAMETER;
    uint64_t DevUc = (uint64_t)DeviceObject;
    std::lock_guard<std::mutex> Guard(gWmiMetaMu);
    switch (Action) {
    case kWmiRegActionRegister: case kWmiRegActionReregister: case kWmiRegActionUpdateGuids:
        gWmiRegisteredDevices.insert(DevUc); return STATUS_SUCCESS;
    case kWmiRegActionDeregister:
        gWmiRegisteredDevices.erase(DevUc); return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS h_WmiTraceMessage(uint64_t LoggerHandle, uint32_t MessageFlags, LPCGUID MessageGuid, uint16_t MessageNumber) {
    if (MessageGuid) {
        GUID G{};
        if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)MessageGuid, &G, sizeof(G)))
            return STATUS_INVALID_PARAMETER;
    }
    if (gWmiLogPrints.fetch_add(1, std::memory_order_relaxed) < kMaxWppWmiRateLogs) {
        Logger::Log("{GRY}\tWmiTraceMessage: log=0x%llx flags=0x%x msg=%u{RESET}\n",
            (unsigned long long)LoggerHandle, MessageFlags, (unsigned)MessageNumber);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_WmiTraceMessageVa(uint64_t LoggerHandle, uint32_t MessageFlags, LPCGUID MessageGuid, uint16_t MessageNumber, uint64_t MessageArgList) {
    (void)MessageArgList;
    return h_WmiTraceMessage(LoggerHandle, MessageFlags, MessageGuid, MessageNumber);
}

NTSTATUS h_IoWMIQuerySingleInstance(PVOID DataBlockObject, PUNICODE_STRING InstanceName, PULONG InOutBufferSize, PVOID OutBuffer) {
    if (!DataBlockObject || !InOutBufferSize) return STATUS_INVALID_PARAMETER;
    GUID BlockGuid{};
    if (!IoWmiLookupBlockGuid((uint64_t)DataBlockObject, BlockGuid)) return (NTSTATUS)0xC0000008L;
    uc_engine* Uc = CurrentUc();
    uint32_t CallerAvail = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)InOutBufferSize, &CallerAvail, sizeof(CallerAvail)))
        return STATUS_INVALID_PARAMETER;
    std::wstring InstStr = L"ACPI\\PNP0C14\\0";
    if (InstanceName) {
        std::wstring Parsed;
        if (UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)InstanceName, Parsed, 256) && !Parsed.empty())
            InstStr = std::move(Parsed);
    }
    const uint32_t InstByteLen = (uint32_t)(InstStr.size() * sizeof(wchar_t));
    const uint32_t NameOff = 0x40u;
    const uint32_t DataOff = (NameOff + 2u + InstByteLen + 7u) & ~7u;
    uint8_t Payload[32] = {};
    const uint32_t One = 1u;
    memcpy(Payload, &One, sizeof(One));
    const uint32_t TotalSize = (DataOff + (uint32_t)sizeof(Payload) + 7u) & ~7u;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)InOutBufferSize, &TotalSize, sizeof(TotalSize)))
        return STATUS_INVALID_PARAMETER;
    if (CallerAvail < TotalSize || !OutBuffer) {
        if (OutBuffer && CallerAvail >= 0x34u) {
            uint8_t Small[0x34] = {};
            uint32_t HdrSz = 0x34u, Flags = kWnodeFlagTooSmall;
            int64_t Ts = GetVirtualSystemTime100Ns();
            memcpy(Small + 0x00, &HdrSz, 4); memcpy(Small + 0x10, &Ts, 8);
            memcpy(Small + 0x18, &BlockGuid, sizeof(GUID)); memcpy(Small + 0x2C, &Flags, 4);
            memcpy(Small + 0x30, &TotalSize, 4);
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBuffer, Small, sizeof(Small));
        }
        return STATUS_BUFFER_TOO_SMALL;
    }
    std::vector<uint8_t> Node(TotalSize, 0);
    uint32_t ProviderId = 1u, Flags = kWnodeFlagSingleInstance, InstIdx = 0u, PayloadSz = (uint32_t)sizeof(Payload);
    int64_t Ts = GetVirtualSystemTime100Ns();
    uint16_t NameBytes16 = (uint16_t)InstByteLen;
    memcpy(Node.data() + 0x00, &TotalSize, 4); memcpy(Node.data() + 0x04, &ProviderId, 4);
    memcpy(Node.data() + 0x10, &Ts, 8); memcpy(Node.data() + 0x18, &BlockGuid, sizeof(GUID));
    memcpy(Node.data() + 0x2C, &Flags, 4); memcpy(Node.data() + 0x30, &NameOff, 4);
    memcpy(Node.data() + 0x34, &InstIdx, 4); memcpy(Node.data() + 0x38, &DataOff, 4);
    memcpy(Node.data() + 0x3C, &PayloadSz, 4); memcpy(Node.data() + NameOff, &NameBytes16, 2);
    if (InstByteLen > 0) memcpy(Node.data() + NameOff + 2u, InstStr.data(), InstByteLen);
    memcpy(Node.data() + DataOff, Payload, sizeof(Payload));
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBuffer, Node.data(), Node.size()) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_IoWMISetNotificationCallback(PVOID Object, PVOID Callback, PVOID Context) {
    if (!Object) return STATUS_INVALID_PARAMETER;
    GUID BlockGuid{};
    if (!IoWmiLookupBlockGuid((uint64_t)Object, BlockGuid)) return (NTSTATUS)0xC0000008L;
    std::lock_guard<std::mutex> Guard(gWmiMetaMu);
    gWmiNotifyCallbacks[(uint64_t)Object] = WmiNotifyEntry{ (uint64_t)Callback, (uint64_t)Context };
    return STATUS_SUCCESS;
}

NTSTATUS h_IoWMIHandleToInstanceName(PVOID DataBlockObject, HANDLE FileHandle, PUNICODE_STRING InstanceName) {
    (void)FileHandle;
    if (!DataBlockObject || !InstanceName) return STATUS_INVALID_PARAMETER;
    GUID BlockGuid{};
    if (!IoWmiLookupBlockGuid((uint64_t)DataBlockObject, BlockGuid)) return (NTSTATUS)0xC0000008L;
    uc_engine* Uc = CurrentUc();
    struct RawUs { uint16_t Length; uint16_t MaximumLength; uint32_t Pad; uint64_t Buffer; } Us{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)InstanceName, &Us, sizeof(Us))) return STATUS_INVALID_PARAMETER;
    static const wchar_t kDefaultInst[] = L"ACPI\\PNP0C14\\0";
    const uint16_t LenBytes = (uint16_t)(wcslen(kDefaultInst) * sizeof(wchar_t));
    const uint16_t MaxBytes = (uint16_t)(LenBytes + sizeof(wchar_t));
    if (Us.Buffer != 0) {
        if (Us.MaximumLength < MaxBytes) return STATUS_BUFFER_TOO_SMALL;
        if (!UnicornMem::WriteGuestBytes(Uc, Us.Buffer, kDefaultInst, MaxBytes)) return STATUS_INVALID_PARAMETER;
        Us.Length = LenBytes;
        return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InstanceName, &Us, sizeof(Us)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    uint64_t AllocUc = UnicornMem::AllocatePoolWithTag(Uc, MaxBytes, 'imWK');
    if (!AllocUc) return (NTSTATUS)0xC000009AL;
    if (!UnicornMem::WriteGuestBytes(Uc, AllocUc, kDefaultInst, MaxBytes)) {
        UnicornMem::FreePool(Uc, AllocUc);
        return STATUS_INVALID_PARAMETER;
    }
    Us.Length = LenBytes; Us.MaximumLength = MaxBytes; Us.Buffer = AllocUc;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)InstanceName, &Us, sizeof(Us))) {
        UnicornMem::FreePool(Uc, AllocUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoWMIWriteEvent(PVOID WnodeEventItem) {
    if (!WnodeEventItem) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint8_t Header[0x30] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)WnodeEventItem, Header, sizeof(Header)))
        return STATUS_INVALID_PARAMETER;
    uint32_t BufSize = 0; GUID G{};
    memcpy(&BufSize, Header + 0x00, 4); memcpy(&G, Header + 0x18, sizeof(GUID));
    if (gWmiLogPrints.fetch_add(1, std::memory_order_relaxed) < kMaxWppWmiRateLogs) {
        Logger::Log("{GRY}\tIoWMIWriteEvent: {%08lX-%04hX-%04hX} size=%u{RESET}\n", G.Data1, G.Data2, G.Data3, BufSize);
    }
    if (IsOwnedPoolAllocationBase((uint64_t)WnodeEventItem)) UnicornMem::FreePool(Uc, (uint64_t)WnodeEventItem);
    return STATUS_SUCCESS;
}

NTSTATUS h_WmiQueryTraceInformation(
    ULONG TraceInformationClass,
    PVOID TraceInformation,
    ULONG TraceInformationLength,
    PULONG RequiredLength,
    PVOID Buffer)
{
    (void)Buffer;
    if (!RequiredLength) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    ULONG ReqLen = 0;
    switch (TraceInformationClass) {
    case 0u:  // TraceIdClass
    case 1u:  // TraceHandleClass
    case 4u:  // GlobalLoggerHandleClass
    case 5u:  // EventLoggerHandleClass
    case 6u:  // AllLoggerHandlesClass
    case 7u:  // TraceHandleByNameClass
    case 9u:  // TraceSessionSettingsClass
        ReqLen = 8u;
        break;
    case 2u:  // TraceEnableFlagsClass
    case 3u:  // TraceEnableLevelClass
    case 8u:  // LoggerEventsLostClass
    case 10u: // LoggerEventsLoggedClass
        ReqLen = 4u;
        break;
    default: {
        ULONG Zero = 0u;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)RequiredLength, &Zero, sizeof(Zero));
        return (NTSTATUS)0xC0000003L; // STATUS_INVALID_INFO_CLASS
    }
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)RequiredLength, &ReqLen, sizeof(ReqLen))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (TraceInformationLength < ReqLen || !TraceInformation) {
        return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    }
    uint8_t OutBuf[8] = {};
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)TraceInformation, OutBuf, ReqLen)) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

} // namespace

namespace WppWmi {

void RegisterWppWmiExports() {
    RegisterWithModule("wpprecorder.sys", "WppAutoLogStart", h_WppAutoLogStart);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogStop", h_WppAutoLogStop);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogTrace", h_WppAutoLogTrace);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogTraceVa", h_WppAutoLogTraceVa);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogCreate", h_WppAutoLogCreate);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogDelete", h_WppAutoLogDelete);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogWrite", h_WppAutoLogWrite);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogSetTag", h_WppAutoLogSetTag);
    RegisterWithModule("wpprecorder.sys", "WppAutoLogGetDefaultHandle", h_WppAutoLogGetDefaultHandle);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderReplay", h_imp_WppRecorderReplay);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderLogCreate", h_imp_WppRecorderLogCreate);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderLogDelete", h_imp_WppRecorderLogDelete);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderLogDumpLiveData", h_imp_WppRecorderLogDumpLiveData);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderLogGetDefault", h_imp_WppRecorderLogGetDefault);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderLogSetIdentifier", h_imp_WppRecorderLogSetIdentifier);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderConfigure", h_imp_WppRecorderConfigure);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderIsDefaultLogAvailable", h_imp_WppRecorderIsDefaultLogAvailable);
    RegisterWithModule("wpprecorder.sys", "imp_WppRecorderGetTriageInfo", h_imp_WppRecorderGetTriageInfo);

    RegisterWithModule("wmilib.sys", "WmiSystemControl", h_WmiSystemControl);
    RegisterWithModule("wmilib.sys", "WmiCompleteRequest", h_WmiCompleteRequest);
    RegisterWithModule("wmilib.sys", "WmiFireEvent", h_WmiFireEvent);

    Provider::AddFuncImpl("IoWMIRegistrationControl", h_IoWMIRegistrationControl);
    Provider::AddFuncImpl("WmiTraceMessage", h_WmiTraceMessage);
    Provider::AddFuncImpl("WmiTraceMessageVa", h_WmiTraceMessageVa);
    Provider::AddFuncImpl("IoWMIQuerySingleInstance", h_IoWMIQuerySingleInstance);
    Provider::AddFuncImpl("IoWMISetNotificationCallback", h_IoWMISetNotificationCallback);
    Provider::AddFuncImpl("IoWMIHandleToInstanceName", h_IoWMIHandleToInstanceName);
    Provider::AddFuncImpl("IoWMIWriteEvent", h_IoWMIWriteEvent);
    Provider::AddFuncImpl("WmiQueryTraceInformation", h_WmiQueryTraceInformation);
}

void ResetAll() {
    { std::lock_guard<std::mutex> Guard(gWppMu); gWppLogs.clear(); gNextWppLogHandle = 0x5750500000000002ULL; }
    { std::lock_guard<std::mutex> Guard(gWmiMetaMu); gWmiRegisteredDevices.clear(); gWmiNotifyCallbacks.clear(); }
    gWppLogPrints.store(0, std::memory_order_relaxed);
    gWmiLogPrints.store(0, std::memory_order_relaxed);
}

} // namespace WppWmi
