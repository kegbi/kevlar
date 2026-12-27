#include "flt_internal.h"
#include "api/nt/nt_file.h"
#include "api/nt/nt_query.h"
#include "api/ob/ob_directory.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace FltDetail {
namespace {

struct FltServerPortState {
    uint64_t ServerPortUc = 0;
    uint64_t FilterUc = 0;
    std::wstring PortName;
    uint64_t ServerPortCookie = 0;
    uint64_t ConnectNotifyCb = 0;
    uint64_t DisconnectNotifyCb = 0;
    uint64_t MessageNotifyCb = 0;
    int32_t MaxConnections = 1;
    std::vector<uint64_t> ClientPorts;
};

struct FltClientPortState {
    uint64_t ClientPortUc = 0;
    uint64_t ServerPortUc = 0;
    uint64_t FilterUc = 0;
    uint64_t ConnectionCookie = 0;
    bool Connected = true;
};

struct FltFileNameEntry {
    uint64_t InfoUc = 0;
    int32_t RefCount = 1;
    std::wstring FullName;
    uint32_t Format = 0;
};

struct FltGenericWorkItemState {
    uint64_t WorkItemUc = 0;
    bool Queued = false;
};

struct CtxSlotKey {
    uint64_t TargetUc = 0;
    uint16_t ContextType = 0;
    bool operator==(const CtxSlotKey& O) const { return TargetUc == O.TargetUc && ContextType == O.ContextType; }
};

struct CtxSlotKeyHash {
    size_t operator()(const CtxSlotKey& K) const {
        return std::hash<uint64_t>{}(K.TargetUc) ^ (std::hash<uint16_t>{}(K.ContextType) << 1);
    }
};

constexpr size_t kFltCtxHeaderBytes = 0x20u;
constexpr uint32_t kFltCtxHeaderMagic = 0x46435458u; // 'XTCF'

std::mutex gFltPortMu;
std::unordered_map<uint64_t, FltServerPortState> gFltServerPorts;
std::unordered_map<uint64_t, FltClientPortState> gFltClientPorts;

std::mutex gFltCtxMu;
std::unordered_map<uint64_t, FltContextEntry> gFltContextsByPayload;
std::unordered_map<CtxSlotKey, uint64_t, CtxSlotKeyHash> gFltContextBindings;

std::mutex gFltNameMu;
std::unordered_map<uint64_t, FltFileNameEntry> gFltFileNames;
std::unordered_map<uint64_t, HANDLE> gFltFileObjToHandle;

std::mutex gFltWorkItemMu;
std::unordered_map<uint64_t, FltGenericWorkItemState> gFltWorkItems;

std::wstring LowerWideStr(const std::wstring& In) {
    std::wstring Out = In;
    for (wchar_t& C : Out) C = (wchar_t)towlower(C);
    return Out;
}

uint64_t FindServerPortByNameLocked(const std::wstring& PortName) {
    std::wstring Low = LowerWideStr(PortName);
    for (const auto& [PortUc, St] : gFltServerPorts) {
        if (LowerWideStr(St.PortName) == Low) return PortUc;
    }
    return 0;
}

void FinalizeContextIfZero(FltContextEntry Ent, bool ShouldFinalize) {
    if (!ShouldFinalize) return;
    auto* Uc = CurrentUc();
    if (!Ent.CleanupInvoked && Ent.CleanupCallbackUc != 0) {
        uint64_t RetRax = 0;
        UnicornEmu::InvokeGuestFunction(Ent.CleanupCallbackUc, Ent.PayloadUc, (uint64_t)Ent.ContextType, 0, 0, 2, &RetRax, 0);
        KevlarTelemetry::RecordCallback("FltContextCleanup", Ent.CleanupCallbackUc, 0, "executed");
    }
    if (Ent.FreeCallbackUc != 0) {
        uint64_t RetRax = 0;
        UnicornEmu::InvokeGuestFunction(Ent.FreeCallbackUc, Ent.PayloadUc, (uint64_t)Ent.ContextType, 0, 0, 2, &RetRax, 0);
    }
    SafeFreePool(Uc, Ent.BaseUc);
}

void ReleaseContextPayloadInternal(uint64_t PayloadUc) {
    if (!PayloadUc) return;
    FltContextEntry ToFinalize;
    bool Finalize = false;
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        auto It = gFltContextsByPayload.find(PayloadUc);
        if (It == gFltContextsByPayload.end()) return;
        It->second.RefCount--;
        if (It->second.RefCount <= 0 && !It->second.Freed) {
            ToFinalize = It->second;
            It->second.Freed = true;
            It->second.CleanupInvoked = true;
            if (ToFinalize.AttachedTarget != 0) {
                CtxSlotKey Key{ ToFinalize.AttachedTarget, ToFinalize.AttachedType };
                auto Bit = gFltContextBindings.find(Key);
                if (Bit != gFltContextBindings.end() && Bit->second == PayloadUc) {
                    gFltContextBindings.erase(Bit);
                }
            }
            gFltContextsByPayload.erase(It);
            Finalize = true;
        }
    }
    FinalizeContextIfZero(ToFinalize, Finalize);
}

NTSTATUS SetContextCommon(uint64_t TargetUc, uint16_t ContextType, uint32_t Operation, uint64_t NewCtxUc, uint64_t* OutOldCtxHost) {
    if (OutOldCtxHost) *OutOldCtxHost = 0;
    if (!TargetUc || !NewCtxUc) return STATUS_INVALID_PARAMETER;

    uint64_t OldCtxToRelease = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        auto Nit = gFltContextsByPayload.find(NewCtxUc);
        if (Nit == gFltContextsByPayload.end() || Nit->second.ContextType != ContextType) {
            return STATUS_INVALID_PARAMETER;
        }
        CtxSlotKey Key{ TargetUc, ContextType };
        auto Bit = gFltContextBindings.find(Key);
        uint64_t Existing = (Bit != gFltContextBindings.end()) ? Bit->second : 0;
        if (Operation == kFltKeepIfExists && Existing != 0) {
            if (OutOldCtxHost) {
                if (auto Eit = gFltContextsByPayload.find(Existing); Eit != gFltContextsByPayload.end()) {
                    Eit->second.RefCount++;
                    *OutOldCtxHost = Existing;
                }
            }
            return kStatusFltContextAlreadyDefined;
        }
        if (Existing != 0 && Existing != NewCtxUc) {
            if (auto Eit = gFltContextsByPayload.find(Existing); Eit != gFltContextsByPayload.end()) {
                Eit->second.AttachedTarget = 0;
                Eit->second.AttachedType = 0;
                if (OutOldCtxHost) *OutOldCtxHost = Existing;
                else OldCtxToRelease = Existing;
            }
        }
        if (Existing != NewCtxUc) {
            Nit->second.RefCount++; // Binding reference (only when binding changes)
            Nit->second.AttachedTarget = TargetUc;
            Nit->second.AttachedType = ContextType;
            gFltContextBindings[Key] = NewCtxUc;
        } else if (OutOldCtxHost) {
            Nit->second.RefCount++; // Caller receives an extra reference to the already-bound context
            *OutOldCtxHost = Existing;
        }
    }
    if (OldCtxToRelease != 0) {
        ReleaseContextPayloadInternal(OldCtxToRelease);
    }
    return STATUS_SUCCESS;
}

NTSTATUS GetContextCommon(uint64_t TargetUc, uint16_t ContextType, uint64_t* OutCtxHost) {
    if (!OutCtxHost) return STATUS_INVALID_PARAMETER;
    *OutCtxHost = 0;
    if (!TargetUc) return kStatusFltContextNotFound;
    std::lock_guard<std::mutex> Guard(gFltCtxMu);
    CtxSlotKey Key{ TargetUc, ContextType };
    auto Bit = gFltContextBindings.find(Key);
    if (Bit == gFltContextBindings.end()) return kStatusFltContextNotFound;
    auto Cit = gFltContextsByPayload.find(Bit->second);
    if (Cit == gFltContextsByPayload.end()) return kStatusFltContextNotFound;
    Cit->second.RefCount++;
    *OutCtxHost = Bit->second;
    return STATUS_SUCCESS;
}

uint64_t AllocateParsedFileNameInfo(uc_engine* Uc, const std::wstring& FullName, uint32_t Format) {
    if (!Uc) return 0;
    size_t StrBytes = FullName.size() * sizeof(wchar_t);
    size_t Total = sizeof(FltFileNameInformationRaw) + StrBytes + sizeof(wchar_t) + 0x10u;
    uint64_t InfoUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'nFlF');
    auto* InfoHost = InfoUc ? (FltFileNameInformationRaw*)UnicornMem::UcToHost(InfoUc) : nullptr;
    if (!InfoHost) {
        SafeFreePool(Uc, InfoUc);
        return 0;
    }
    memset(InfoHost, 0, Total);
    InfoHost->Size = (uint16_t)sizeof(FltFileNameInformationRaw);
    InfoHost->Format = Format;
    uint64_t StrUc = InfoUc + sizeof(FltFileNameInformationRaw);
    auto* StrHost = (uint8_t*)InfoHost + sizeof(FltFileNameInformationRaw);
    if (StrBytes > 0) memcpy(StrHost, FullName.data(), StrBytes);
    InfoHost->Name.Length = (USHORT)StrBytes;
    InfoHost->Name.MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    InfoHost->Name.Buffer = (PWSTR)StrUc;
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        gFltFileNames[InfoUc] = FltFileNameEntry{ InfoUc, 1, FullName, Format };
    }
    return InfoUc;
}

void ParseFileNameIntoStruct(FltFileNameInformationRaw* Info) {
    if (!Info || !Info->Name.Buffer || Info->Name.Length < sizeof(wchar_t)) return;
    const wchar_t* Buf = UcPtr(Info->Name.Buffer);
    if (!Buf) return;
    size_t TotalChars = Info->Name.Length / sizeof(wchar_t);
    std::wstring_view Sv(Buf, TotalChars);
    uint64_t BaseUc = (uint64_t)Info->Name.Buffer;

    auto SetSlice = [&](UNICODE_STRING& Us, size_t Start, size_t Len) {
        Us.Length = (USHORT)(Len * sizeof(wchar_t));
        Us.MaximumLength = Us.Length;
        Us.Buffer = (Len > 0) ? (PWSTR)(BaseUc + Start * sizeof(wchar_t)) : nullptr;
    };

    size_t VolLen = 0;
    if (Sv.size() >= 8 && _wcsnicmp(Sv.data(), L"\\Device\\", 8) == 0) {
        size_t NextSlash = Sv.find(L'\\', 8);
        VolLen = (NextSlash == std::wstring_view::npos) ? Sv.size() : NextSlash;
        SetSlice(Info->Volume, 0, VolLen);
    }
    size_t LastSlash = Sv.rfind(L'\\');
    if (LastSlash != std::wstring_view::npos && LastSlash >= VolLen) {
        SetSlice(Info->ParentDir, VolLen, (LastSlash + 1) - VolLen);
        size_t FinalStart = LastSlash + 1;
        size_t FinalLen = Sv.size() - FinalStart;
        SetSlice(Info->FinalComponent, FinalStart, FinalLen);
        std::wstring_view Final = Sv.substr(FinalStart, FinalLen);
        size_t Colon = Final.find(L':');
        std::wstring_view BasePart = (Colon == std::wstring_view::npos) ? Final : Final.substr(0, Colon);
        if (Colon != std::wstring_view::npos) {
            SetSlice(Info->Stream, FinalStart + Colon, Final.size() - Colon);
        }
        size_t Dot = BasePart.rfind(L'.');
        if (Dot != std::wstring_view::npos && Dot + 1 < BasePart.size()) {
            SetSlice(Info->Extension, FinalStart + Dot + 1, BasePart.size() - Dot - 1);
        }
    }
    Info->NamesParsed = 0x000Fu; // FLTFL_FILE_NAME_PARSED_ALL
}

NTSTATUS FltCreateFileInternal(
    PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject,
    ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock, PLARGE_INTEGER AllocSize,
    ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts,
    PVOID EaBuffer, ULONG EaLength, ULONG Flags)
{
    (void)Filter; (void)Instance; (void)Flags;
    if (!FileHandle || !ObjAttr) return STATUS_INVALID_PARAMETER;
    auto* HostFoOut = FileObject ? UcPtr(FileObject) : nullptr;
    if (HostFoOut) *HostFoOut = nullptr;
    NTSTATUS St = h_NtCreateFile(
        FileHandle, DesiredAccess, (OBJECT_ATTRIBUTES*)ObjAttr, IoStatusBlock,
        AllocSize, FileAttrs, ShareAccess, CreateDisp, CreateOpts, EaBuffer, EaLength);
    if (St < 0 || !HostFoOut) return St;

    HANDLE CreatedHandle = nullptr;
    if (auto* HostH = UcPtr(FileHandle)) CreatedHandle = *HostH;
    std::wstring NtPath = ObjectDirectoryManager::ResolveObjectAttributesNtPath((OBJECT_ATTRIBUTES*)ObjAttr);
    auto* Uc = CurrentUc();
    if (!Uc) return St;
    size_t StrBytes = NtPath.size() * sizeof(wchar_t);
    uint64_t FoUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(_FILE_OBJECT) + StrBytes + 0x10u, 'bOlF');
    auto* FoHost = FoUc ? (_FILE_OBJECT*)UnicornMem::UcToHost(FoUc) : nullptr;
    if (!FoHost) {
        SafeFreePool(Uc, FoUc);
        return St;
    }
    memset(FoHost, 0, sizeof(_FILE_OBJECT) + StrBytes + 0x10u);
    FoHost->Type = 5;
    FoHost->Size = sizeof(_FILE_OBJECT);
    if (StrBytes > 0) {
        memcpy((uint8_t*)FoHost + sizeof(_FILE_OBJECT), NtPath.data(), StrBytes);
        FoHost->FileName.Length = (USHORT)StrBytes;
        FoHost->FileName.MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
        FoHost->FileName.Buffer = (PWSTR)(FoUc + sizeof(_FILE_OBJECT));
    }
    ObjectDirectoryManager::RegisterNamedObjectPath(FoUc, NtPath, L"");
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        gFltFileObjToHandle[FoUc] = CreatedHandle;
    }
    *HostFoOut = (PVOID)FoUc;
    return St;
}

HANDLE LookupHandleForFileObject(PVOID FileObject) {
    if (!FileObject) return nullptr;
    std::lock_guard<std::mutex> Guard(gFltNameMu);
    auto It = gFltFileObjToHandle.find((uint64_t)FileObject);
    return (It != gFltFileObjToHandle.end()) ? It->second : nullptr;
}

NTSTATUS FltReadWriteHelper(bool IsWrite, PVOID FileObject, PLARGE_INTEGER ByteOffset, ULONG Length, PVOID Buffer, PULONG BytesTransferred) {
    auto* HostXfer = BytesTransferred ? UcPtr(BytesTransferred) : nullptr;
    if (HostXfer) *HostXfer = 0;
    HANDLE HFile = LookupHandleForFileObject(FileObject);
    if (!HFile) return kStatusInvalidHandle;
    auto* Uc = CurrentUc();
    uint64_t IsbUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(_IO_STATUS_BLOCK), 'sIoF') : 0;
    auto* IsbHost = IsbUc ? (_IO_STATUS_BLOCK*)UnicornMem::UcToHost(IsbUc) : nullptr;
    if (!IsbHost) { SafeFreePool(Uc, IsbUc); return kStatusInsufficientResources; }
    memset(IsbHost, 0, sizeof(*IsbHost));
    NTSTATUS St = IsWrite
        ? h_NtWriteFile(HFile, nullptr, nullptr, nullptr, (PVOID)IsbUc, Buffer, Length, ByteOffset, nullptr)
        : h_NtReadFile(HFile, nullptr, nullptr, nullptr, (PVOID)IsbUc, Buffer, Length, ByteOffset, nullptr);
    if (HostXfer) *HostXfer = (ULONG)IsbHost->Information;
    SafeFreePool(Uc, IsbUc);
    return St;
}

} // namespace

// ===== Cross-module lifecycle hooks =====

void CloseOwnedPortsForFilter(uint64_t FilterUc) {
    std::vector<uint64_t> ServerPorts, ClientPorts;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        for (auto It = gFltClientPorts.begin(); It != gFltClientPorts.end();) {
            if (It->second.FilterUc == FilterUc) {
                ClientPorts.push_back(It->first);
                It = gFltClientPorts.erase(It);
            } else {
                ++It;
            }
        }
        for (auto It = gFltServerPorts.begin(); It != gFltServerPorts.end();) {
            if (It->second.FilterUc == FilterUc) {
                ServerPorts.push_back(It->first);
                It = gFltServerPorts.erase(It);
            } else {
                ++It;
            }
        }
    }
    auto* Uc = CurrentUc();
    for (uint64_t Cp : ClientPorts) SafeFreePool(Uc, Cp);
    for (uint64_t Sp : ServerPorts) SafeFreePool(Uc, Sp);
}

void ReleaseContextsForTarget(uint64_t TargetUc, uint16_t ContextType) {
    std::vector<uint64_t> ToRelease;
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        if (ContextType == 0) {
            for (const auto& [PayloadUc, Ent] : gFltContextsByPayload) {
                if (Ent.FilterUc == TargetUc && Ent.AttachedTarget != 0) ToRelease.push_back(PayloadUc);
            }
            for (uint64_t P : ToRelease) {
                if (auto It = gFltContextsByPayload.find(P); It != gFltContextsByPayload.end()) {
                    CtxSlotKey Key{ It->second.AttachedTarget, It->second.AttachedType };
                    gFltContextBindings.erase(Key);
                    It->second.AttachedTarget = 0;
                    It->second.AttachedType = 0;
                }
            }
        } else {
            CtxSlotKey Key{ TargetUc, ContextType };
            auto Bit = gFltContextBindings.find(Key);
            if (Bit != gFltContextBindings.end()) {
                ToRelease.push_back(Bit->second);
                gFltContextBindings.erase(Bit);
                if (auto Cit = gFltContextsByPayload.find(ToRelease.back()); Cit != gFltContextsByPayload.end()) {
                    Cit->second.AttachedTarget = 0;
                    Cit->second.AttachedType = 0;
                }
            }
        }
    }
    for (uint64_t P : ToRelease) ReleaseContextPayloadInternal(P);
}

void ResetCommAndContextState() {
    auto* Uc = CurrentUc();
    std::vector<uint64_t> Pools;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        for (const auto& [P, _] : gFltClientPorts) Pools.push_back(P);
        for (const auto& [P, _] : gFltServerPorts) Pools.push_back(P);
        gFltClientPorts.clear();
        gFltServerPorts.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        for (const auto& [_, Ent] : gFltContextsByPayload) Pools.push_back(Ent.BaseUc);
        gFltContextsByPayload.clear();
        gFltContextBindings.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        for (const auto& [P, _] : gFltFileNames) Pools.push_back(P);
        gFltFileNames.clear();
        gFltFileObjToHandle.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gFltWorkItemMu);
        for (const auto& [P, _] : gFltWorkItems) Pools.push_back(P);
        gFltWorkItems.clear();
    }
    for (uint64_t P : Pools) SafeFreePool(Uc, P);
}

} // namespace FltDetail

using namespace FltDetail;

// ===== Communication Ports =====

NTSTATUS h_FltCreateCommunicationPort(
    PVOID Filter, PVOID* ServerPort, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ServerPortCookie,
    PVOID ConnectNotifyCallback, PVOID DisconnectNotifyCallback, PVOID MessageNotifyCallback, LONG MaxConnections)
{
    auto* HostOut = ServerPort ? UcPtr(ServerPort) : nullptr;
    if (!Filter || !HostOut) return STATUS_INVALID_PARAMETER;
    std::wstring PortName = ObjectAttributes ? ObjectDirectoryManager::ResolveObjectAttributesNtPath(ObjectAttributes) : L"";
    auto* Uc = CurrentUc();
    uint64_t PortUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, 0x80u, 'rPmF') : 0;
    if (!PortUc) return kStatusInsufficientResources;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        gFltServerPorts[PortUc] = FltServerPortState{
            PortUc, (uint64_t)Filter, PortName, (uint64_t)ServerPortCookie,
            (uint64_t)ConnectNotifyCallback, (uint64_t)DisconnectNotifyCallback, (uint64_t)MessageNotifyCallback,
            MaxConnections > 0 ? MaxConnections : 1, {}
        };
    }
    *HostOut = (PVOID)PortUc;
    Logger::Log("{GRN}FltCreateCommunicationPort: name=%ls port=0x%llx{RESET}\n", PortName.c_str(), PortUc);
    return STATUS_SUCCESS;
}

void h_FltCloseCommunicationPort(PVOID ServerPort) {
    uint64_t PortUc = (uint64_t)ServerPort;
    if (!PortUc) return;
    std::vector<uint64_t> Clients;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        auto It = gFltServerPorts.find(PortUc);
        if (It != gFltServerPorts.end()) {
            Clients = It->second.ClientPorts;
            for (uint64_t Cp : Clients) gFltClientPorts.erase(Cp);
            gFltServerPorts.erase(It);
            Found = true;
        }
    }
    auto* Uc = CurrentUc();
    for (uint64_t Cp : Clients) SafeFreePool(Uc, Cp);
    if (Found) SafeFreePool(Uc, PortUc);
}

void h_FltCloseClientPort(PVOID Filter, PVOID* ClientPort) {
    (void)Filter;
    auto* HostCp = ClientPort ? UcPtr(ClientPort) : nullptr;
    if (!HostCp || !*HostCp) return;
    uint64_t CpUc = (uint64_t)*HostCp;
    *HostCp = nullptr;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        auto It = gFltClientPorts.find(CpUc);
        if (It != gFltClientPorts.end()) {
            uint64_t SpUc = It->second.ServerPortUc;
            gFltClientPorts.erase(It);
            if (auto Sit = gFltServerPorts.find(SpUc); Sit != gFltServerPorts.end()) {
                auto& V = Sit->second.ClientPorts;
                V.erase(std::remove(V.begin(), V.end(), CpUc), V.end());
            }
            Found = true;
        }
    }
    if (Found) SafeFreePool(CurrentUc(), CpUc);
}

NTSTATUS h_FltSendMessage(
    PVOID Filter, PVOID* ClientPort, PVOID SenderBuffer, ULONG SenderBufferLength,
    PVOID ReplyBuffer, PULONG ReplyLength, PLARGE_INTEGER Timeout)
{
    (void)Filter; (void)SenderBuffer; (void)SenderBufferLength; (void)ReplyBuffer; (void)Timeout;
    auto* HostCp = ClientPort ? UcPtr(ClientPort) : nullptr;
    if (!HostCp || !*HostCp) return kStatusPortDisconnected;
    bool Connected = false;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        auto It = gFltClientPorts.find((uint64_t)*HostCp);
        Connected = (It != gFltClientPorts.end() && It->second.Connected);
    }
    if (ReplyLength) {
        if (auto* HostRL = UcPtr(ReplyLength)) *HostRL = 0;
    }
    return Connected ? STATUS_SUCCESS : kStatusPortDisconnected;
}

// ===== Context Management =====

NTSTATUS h_FltAllocateContext(PVOID Filter, uint16_t ContextType, uint64_t ContextSize, uint32_t PoolType, PVOID* ReturnedContext) {
    (void)PoolType;
    auto* HostOut = ReturnedContext ? UcPtr(ReturnedContext) : nullptr;
    if (!Filter || !HostOut || ContextSize == 0 || ContextSize > 0x100000u) return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;
    FltContextRegEntry Reg;
    if (!LookupFilterContextReg((uint64_t)Filter, ContextType, Reg)) {
        return kStatusFltInvalidContextRegistration;
    }
    auto* Uc = CurrentUc();
    uint64_t BaseUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, kFltCtxHeaderBytes + ContextSize, Reg.PoolTag ? Reg.PoolTag : 'xtCF') : 0;
    auto* BaseHost = BaseUc ? (uint8_t*)UnicornMem::UcToHost(BaseUc) : nullptr;
    if (!BaseHost) {
        SafeFreePool(Uc, BaseUc);
        return kStatusInsufficientResources;
    }
    memset(BaseHost, 0, kFltCtxHeaderBytes + ContextSize);
    *(uint32_t*)(BaseHost + 0x00) = kFltCtxHeaderMagic;
    *(uint16_t*)(BaseHost + 0x04) = ContextType;
    *(uint32_t*)(BaseHost + 0x08) = (uint32_t)ContextSize;
    uint64_t PayloadUc = BaseUc + kFltCtxHeaderBytes;
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        gFltContextsByPayload[PayloadUc] = FltContextEntry{
            BaseUc, PayloadUc, (uint64_t)Filter, ContextType, (uint32_t)ContextSize,
            Reg.PoolTag, Reg.CleanupCallbackUc, Reg.FreeCallbackUc, 1, false, false, 0, 0
        };
    }
    *HostOut = (PVOID)PayloadUc;
    return STATUS_SUCCESS;
}

void h_FltReferenceContext(PVOID Context) {
    if (!Context) return;
    std::lock_guard<std::mutex> Guard(gFltCtxMu);
    if (auto It = gFltContextsByPayload.find((uint64_t)Context); It != gFltContextsByPayload.end()) {
        It->second.RefCount++;
    }
}

void h_FltReleaseContext(PVOID Context) {
    ReleaseContextPayloadInternal((uint64_t)Context);
}

void h_FltDeleteContext(PVOID Context) {
    uint64_t PayloadUc = (uint64_t)Context;
    if (!PayloadUc) return;
    bool HadBinding = false;
    {
        std::lock_guard<std::mutex> Guard(gFltCtxMu);
        auto It = gFltContextsByPayload.find(PayloadUc);
        if (It != gFltContextsByPayload.end() && It->second.AttachedTarget != 0) {
            CtxSlotKey Key{ It->second.AttachedTarget, It->second.AttachedType };
            if (auto Bit = gFltContextBindings.find(Key); Bit != gFltContextBindings.end() && Bit->second == PayloadUc) {
                gFltContextBindings.erase(Bit);
                It->second.AttachedTarget = 0;
                It->second.AttachedType = 0;
                HadBinding = true;
            }
        }
    }
    if (HadBinding) ReleaseContextPayloadInternal(PayloadUc);
}

static NTSTATUS SetCtxExport(uint64_t Target, uint16_t Type, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) {
    uint64_t OldVal = 0;
    NTSTATUS St = SetContextCommon(Target, Type, Op, (uint64_t)NewCtx, OldCtx ? &OldVal : nullptr);
    if (OldCtx) {
        if (auto* HostOld = UcPtr(OldCtx)) *HostOld = (PVOID)OldVal;
    }
    return St;
}

static NTSTATUS GetCtxExport(uint64_t Target, uint16_t Type, PVOID* OutCtx) {
    auto* HostOut = OutCtx ? UcPtr(OutCtx) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    uint64_t Val = 0;
    NTSTATUS St = GetContextCommon(Target, Type, &Val);
    *HostOut = (PVOID)Val;
    return St;
}

NTSTATUS h_FltSetVolumeContext(PVOID Volume, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) { return SetCtxExport((uint64_t)Volume, kFltContextVolume, Op, NewCtx, OldCtx); }
NTSTATUS h_FltGetVolumeContext(PVOID Filter, PVOID Volume, PVOID* Ctx) { (void)Filter; return GetCtxExport((uint64_t)Volume, kFltContextVolume, Ctx); }
NTSTATUS h_FltSetInstanceContext(PVOID Inst, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) { return SetCtxExport((uint64_t)Inst, kFltContextInstance, Op, NewCtx, OldCtx); }
NTSTATUS h_FltGetInstanceContext(PVOID Inst, PVOID* Ctx) { return GetCtxExport((uint64_t)Inst, kFltContextInstance, Ctx); }
NTSTATUS h_FltSetFileContext(PVOID Inst, PVOID Fo, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) { (void)Inst; return SetCtxExport((uint64_t)Fo, kFltContextFile, Op, NewCtx, OldCtx); }
NTSTATUS h_FltGetFileContext(PVOID Inst, PVOID Fo, PVOID* Ctx) { (void)Inst; return GetCtxExport((uint64_t)Fo, kFltContextFile, Ctx); }
NTSTATUS h_FltSetStreamContext(PVOID Inst, PVOID Fo, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) { (void)Inst; return SetCtxExport((uint64_t)Fo, kFltContextStream, Op, NewCtx, OldCtx); }
NTSTATUS h_FltGetStreamContext(PVOID Inst, PVOID Fo, PVOID* Ctx) { (void)Inst; return GetCtxExport((uint64_t)Fo, kFltContextStream, Ctx); }
NTSTATUS h_FltSetStreamHandleContext(PVOID Inst, PVOID Fo, uint32_t Op, PVOID NewCtx, PVOID* OldCtx) { (void)Inst; return SetCtxExport((uint64_t)Fo, kFltContextStreamHandle, Op, NewCtx, OldCtx); }
NTSTATUS h_FltGetStreamHandleContext(PVOID Inst, PVOID Fo, PVOID* Ctx) { (void)Inst; return GetCtxExport((uint64_t)Fo, kFltContextStreamHandle, Ctx); }

// ===== File Name Info =====

NTSTATUS h_FltGetFileNameInformationUnsafe(PVOID FileObject, PVOID Instance, uint32_t NameOptions, PVOID* FileNameInformation) {
    (void)Instance;
    auto* HostOut = FileNameInformation ? UcPtr(FileNameInformation) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;
    std::wstring NtPath, DosPath;
    if (FileObject) {
        if (!ObjectDirectoryManager::LookupNamedObjectPath((uint64_t)FileObject, NtPath, DosPath)) {
            if (const auto* Fo = (const _FILE_OBJECT*)UcPtr(FileObject)) {
                if (Fo->FileName.Buffer && Fo->FileName.Length >= sizeof(wchar_t)) {
                    if (const auto* Buf = UcPtr(Fo->FileName.Buffer)) {
                        NtPath.assign(Buf, Fo->FileName.Length / sizeof(wchar_t));
                    }
                }
            }
        }
    }
    if (NtPath.empty()) NtPath = L"\\Device\\HarddiskVolume3\\unknown.dat";
    uint64_t InfoUc = AllocateParsedFileNameInfo(CurrentUc(), NtPath, NameOptions & 0xFFu);
    if (!InfoUc) return kStatusInsufficientResources;
    *HostOut = (PVOID)InfoUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetFileNameInformation(PVOID CallbackData, uint32_t NameOptions, PVOID* FileNameInformation) {
    const auto* Cbd = (const FltCallbackDataRaw*)UcPtr(CallbackData);
    if (!Cbd || !Cbd->Iopb) return STATUS_INVALID_PARAMETER;
    const auto* Iopb = (const FltIoParameterBlockRaw*)UcPtr((PVOID)Cbd->Iopb);
    if (!Iopb) return STATUS_INVALID_PARAMETER;
    return h_FltGetFileNameInformationUnsafe((PVOID)Iopb->TargetFileObject, (PVOID)Iopb->TargetInstance, NameOptions, FileNameInformation);
}

NTSTATUS h_FltParseFileNameInformation(PVOID FileNameInformation) {
    auto* Info = (FltFileNameInformationRaw*)UcPtr(FileNameInformation);
    if (!Info) return STATUS_INVALID_PARAMETER;
    ParseFileNameIntoStruct(Info);
    return STATUS_SUCCESS;
}

void h_FltReferenceFileNameInformation(PVOID FileNameInformation) {
    if (!FileNameInformation) return;
    std::lock_guard<std::mutex> Guard(gFltNameMu);
    if (auto It = gFltFileNames.find((uint64_t)FileNameInformation); It != gFltFileNames.end()) It->second.RefCount++;
}

void h_FltReleaseFileNameInformation(PVOID FileNameInformation) {
    uint64_t InfoUc = (uint64_t)FileNameInformation;
    if (!InfoUc) return;
    bool FreeIt = false;
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        auto It = gFltFileNames.find(InfoUc);
        if (It != gFltFileNames.end()) {
            It->second.RefCount--;
            if (It->second.RefCount <= 0) {
                gFltFileNames.erase(It);
                FreeIt = true;
            }
        }
    }
    if (FreeIt) SafeFreePool(CurrentUc(), InfoUc);
}

// ===== Filter File I/O =====

NTSTATUS h_FltClose(HANDLE FileHandle) {
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE) return kStatusInvalidHandle;
    uint64_t FoToFree = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        for (auto It = gFltFileObjToHandle.begin(); It != gFltFileObjToHandle.end(); ++It) {
            if (It->second == FileHandle) {
                FoToFree = It->first;
                gFltFileObjToHandle.erase(It);
                break;
            }
        }
    }
    NTSTATUS St = h_ZwClose(FileHandle);
    if (FoToFree) SafeFreePool(CurrentUc(), FoToFree);
    return St;
}

NTSTATUS h_FltCreateFile(PVOID Filter, PVOID Instance, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags) {
    return FltCreateFileInternal(Filter, Instance, FileHandle, nullptr, DesiredAccess, ObjAttr, IoStatusBlock, AllocSize, FileAttrs, ShareAccess, CreateDisp, CreateOpts, EaBuffer, EaLength, Flags);
}

NTSTATUS h_FltCreateFileEx(PVOID Filter, PVOID Instance, PHANDLE FileHandle, PVOID* FileObject, ACCESS_MASK DesiredAccess, PVOID ObjAttr, PVOID IoStatusBlock, PLARGE_INTEGER AllocSize, ULONG FileAttrs, ULONG ShareAccess, ULONG CreateDisp, ULONG CreateOpts, PVOID EaBuffer, ULONG EaLength, ULONG Flags) {
    return FltCreateFileInternal(Filter, Instance, FileHandle, FileObject, DesiredAccess, ObjAttr, IoStatusBlock, AllocSize, FileAttrs, ShareAccess, CreateDisp, CreateOpts, EaBuffer, EaLength, Flags);
}

NTSTATUS h_FltReadFile(PVOID Inst, PVOID Fo, PLARGE_INTEGER ByteOff, ULONG Len, PVOID Buf, ULONG Flags, PULONG BytesRead, PVOID Cb, PVOID Ctx) {
    (void)Inst; (void)Flags; (void)Cb; (void)Ctx;
    return FltReadWriteHelper(false, Fo, ByteOff, Len, Buf, BytesRead);
}

NTSTATUS h_FltWriteFile(PVOID Inst, PVOID Fo, PLARGE_INTEGER ByteOff, ULONG Len, PVOID Buf, ULONG Flags, PULONG BytesWritten, PVOID Cb, PVOID Ctx) {
    (void)Inst; (void)Flags; (void)Cb; (void)Ctx;
    return FltReadWriteHelper(true, Fo, ByteOff, Len, Buf, BytesWritten);
}

NTSTATUS h_FltQueryInformationFile(PVOID Inst, PVOID Fo, PVOID Info, ULONG Len, uint32_t Cls, PULONG LenRet) {
    (void)Inst;
    auto* HostRet = LenRet ? UcPtr(LenRet) : nullptr;
    if (HostRet) *HostRet = 0;
    HANDLE HFile = LookupHandleForFileObject(Fo);
    if (!HFile) return kStatusInvalidHandle;
    auto* Uc = CurrentUc();
    uint64_t IsbUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(_IO_STATUS_BLOCK), 'sIoF') : 0;
    auto* IsbHost = IsbUc ? (_IO_STATUS_BLOCK*)UnicornMem::UcToHost(IsbUc) : nullptr;
    if (!IsbHost) { SafeFreePool(Uc, IsbUc); return kStatusInsufficientResources; }
    memset(IsbHost, 0, sizeof(*IsbHost));
    NTSTATUS St = h_NtQueryInformationFile(HFile, (PVOID)IsbUc, Info, Len, (FILE_INFORMATION_CLASS)Cls);
    if (HostRet) *HostRet = (ULONG)IsbHost->Information;
    SafeFreePool(Uc, IsbUc);
    return St;
}

NTSTATUS h_FltSetInformationFile(PVOID Inst, PVOID Fo, PVOID Info, ULONG Len, uint32_t Cls) {
    (void)Inst;
    HANDLE HFile = LookupHandleForFileObject(Fo);
    if (!HFile) return kStatusInvalidHandle;
    auto* Uc = CurrentUc();
    uint64_t IsbUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(_IO_STATUS_BLOCK), 'sIoF') : 0;
    auto* IsbHost = IsbUc ? (_IO_STATUS_BLOCK*)UnicornMem::UcToHost(IsbUc) : nullptr;
    if (!IsbHost) { SafeFreePool(Uc, IsbUc); return kStatusInsufficientResources; }
    memset(IsbHost, 0, sizeof(*IsbHost));
    NTSTATUS St = h_ZwSetInformationFile(HFile, (PVOID)IsbUc, Info, Len, (FILE_INFORMATION_CLASS)Cls);
    SafeFreePool(Uc, IsbUc);
    return St;
}

// ===== Generic Work Items =====

PVOID h_FltAllocateGenericWorkItem() {
    auto* Uc = CurrentUc();
    uint64_t WiUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, 0x40u, 'iWmF') : 0;
    if (!WiUc) return nullptr;
    {
        std::lock_guard<std::mutex> Guard(gFltWorkItemMu);
        gFltWorkItems[WiUc] = FltGenericWorkItemState{ WiUc, false };
    }
    return (PVOID)WiUc;
}

NTSTATUS h_FltQueueGenericWorkItem(PVOID FltWorkItem, PVOID FltObject, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context) {
    (void)QueueType;
    uint64_t WiUc = (uint64_t)FltWorkItem;
    if (!WiUc || !WorkerRoutine) return STATUS_INVALID_PARAMETER;
    {
        std::lock_guard<std::mutex> Guard(gFltWorkItemMu);
        auto It = gFltWorkItems.find(WiUc);
        if (It == gFltWorkItems.end()) return STATUS_INVALID_PARAMETER;
        It->second.Queued = true;
    }
    uint64_t RetRax = 0;
    UnicornEmu::InvokeGuestFunction((uint64_t)WorkerRoutine, WiUc, (uint64_t)FltObject, (uint64_t)Context, 0, 3, &RetRax, 0);
    {
        std::lock_guard<std::mutex> Guard(gFltWorkItemMu);
        if (auto It = gFltWorkItems.find(WiUc); It != gFltWorkItems.end()) It->second.Queued = false;
    }
    return STATUS_SUCCESS;
}

void h_FltFreeGenericWorkItem(PVOID FltWorkItem) {
    uint64_t WiUc = (uint64_t)FltWorkItem;
    if (!WiUc) return;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gFltWorkItemMu);
        auto It = gFltWorkItems.find(WiUc);
        if (It != gFltWorkItems.end()) {
            gFltWorkItems.erase(It);
            Found = true;
        }
    }
    if (Found) SafeFreePool(CurrentUc(), WiUc);
}

// ===== Replay Dispatchers & Registration =====

namespace FltMgr {

NTSTATUS DispatchPortConnect(const std::wstring& PortName, const std::vector<uint8_t>& ContextBytes, uint64_t* OutClientPortUc) {
    if (OutClientPortUc) *OutClientPortUc = 0;
    FltServerPortState Sp;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        uint64_t SpUc = FindServerPortByNameLocked(PortName);
        if (!SpUc) return kStatusObjectNameNotFound;
        Sp = gFltServerPorts[SpUc];
        if ((int32_t)Sp.ClientPorts.size() >= Sp.MaxConnections) return kStatusTooManyOpenedFiles;
    }
    auto* Uc = CurrentUc();
    if (!Uc) return kStatusInsufficientResources;
    uint64_t CpUc = UnicornMem::AllocatePoolWithTag(Uc, 0x40u, 'pCmF');
    uint64_t CtxUc = ContextBytes.empty() ? 0 : UnicornMem::AllocatePoolWithTag(Uc, ContextBytes.size(), 'cCmF');
    uint64_t CookieSlotUc = UnicornMem::AllocatePoolWithTag(Uc, 8u, 'kCmF');
    auto* CtxHost = CtxUc ? UnicornMem::UcToHost(CtxUc) : nullptr;
    auto* CookieHost = CookieSlotUc ? (uint64_t*)UnicornMem::UcToHost(CookieSlotUc) : nullptr;
    if (!CpUc || !CookieHost || (!ContextBytes.empty() && !CtxHost)) {
        SafeFreePool(Uc, CpUc);
        SafeFreePool(Uc, CtxUc);
        SafeFreePool(Uc, CookieSlotUc);
        return kStatusInsufficientResources;
    }
    if (CtxHost) memcpy(CtxHost, ContextBytes.data(), ContextBytes.size());
    *CookieHost = 0;

    NTSTATUS St = STATUS_SUCCESS;
    if (Sp.ConnectNotifyCb != 0) {
        uint64_t RetRax = 0;
        UnicornEmu::InvokeGuestFunction(
            Sp.ConnectNotifyCb, CpUc, Sp.ServerPortCookie, CtxUc, (uint64_t)ContextBytes.size(), 5, &RetRax, 0,
            0xFFFFFFFFu, 0x40000ULL, CookieSlotUc);
        St = (NTSTATUS)(uint32_t)RetRax;
    }
    uint64_t ConnCookie = *CookieHost;
    SafeFreePool(Uc, CtxUc);
    SafeFreePool(Uc, CookieSlotUc);
    if (St < 0) {
        SafeFreePool(Uc, CpUc);
        return St;
    }
    NTSTATUS InsertSt = STATUS_SUCCESS;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        auto Sit = gFltServerPorts.find(Sp.ServerPortUc);
        if (Sit == gFltServerPorts.end()) {
            InsertSt = kStatusPortDisconnected;
        } else if ((int32_t)Sit->second.ClientPorts.size() >= Sit->second.MaxConnections) {
            InsertSt = kStatusTooManyOpenedFiles;
        } else {
            gFltClientPorts[CpUc] = FltClientPortState{ CpUc, Sp.ServerPortUc, Sp.FilterUc, ConnCookie, true };
            Sit->second.ClientPorts.push_back(CpUc);
        }
    }
    if (InsertSt < 0) {
        SafeFreePool(Uc, CpUc);
        return InsertSt;
    }
    if (OutClientPortUc) *OutClientPortUc = CpUc;
    return STATUS_SUCCESS;
}

PortMessageResult DispatchPortMessage(const std::wstring& PortName, uint64_t ClientPortUc, const std::vector<uint8_t>& InBytes, uint32_t OutLen) {
    PortMessageResult Res;
    uint64_t MsgCb = 0, ConnCookie = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        uint64_t ResolvedCp = ClientPortUc;
        if (!ResolvedCp && !PortName.empty()) {
            uint64_t SpUc = FindServerPortByNameLocked(PortName);
            if (SpUc && !gFltServerPorts[SpUc].ClientPorts.empty()) ResolvedCp = gFltServerPorts[SpUc].ClientPorts.back();
        }
        auto Cit = gFltClientPorts.find(ResolvedCp);
        if (Cit == gFltClientPorts.end() || !Cit->second.Connected) {
            Res.Status = kStatusPortDisconnected;
            return Res;
        }
        auto Sit = gFltServerPorts.find(Cit->second.ServerPortUc);
        if (Sit == gFltServerPorts.end()) {
            Res.Status = kStatusPortDisconnected;
            return Res;
        }
        MsgCb = Sit->second.MessageNotifyCb;
        ConnCookie = Cit->second.ConnectionCookie;
    }
    if (!MsgCb) return Res;
    auto* Uc = CurrentUc();
    uint64_t InUc = InBytes.empty() ? 0 : UnicornMem::AllocatePoolWithTag(Uc, InBytes.size(), 'iMmF');
    uint64_t OutUc = OutLen > 0 ? UnicornMem::AllocatePoolWithTag(Uc, OutLen, 'oMmF') : 0;
    uint64_t RetLenUc = UnicornMem::AllocatePoolWithTag(Uc, 4u, 'lMmF');
    auto* InHost = InUc ? UnicornMem::UcToHost(InUc) : nullptr;
    auto* OutHost = OutUc ? (uint8_t*)UnicornMem::UcToHost(OutUc) : nullptr;
    auto* RetLenHost = RetLenUc ? (uint32_t*)UnicornMem::UcToHost(RetLenUc) : nullptr;
    if ((InBytes.size() > 0 && !InHost) || (OutLen > 0 && !OutHost) || !RetLenHost) {
        SafeFreePool(Uc, InUc);
        SafeFreePool(Uc, OutUc);
        SafeFreePool(Uc, RetLenUc);
        Res.Status = kStatusInsufficientResources;
        return Res;
    }
    if (InHost) memcpy(InHost, InBytes.data(), InBytes.size());
    if (OutHost) memset(OutHost, 0, OutLen);
    *RetLenHost = 0;

    uint64_t RetRax = 0;
    UnicornEmu::InvokeGuestFunction(
        MsgCb, ConnCookie, InUc, (uint64_t)InBytes.size(), OutUc, 6, &RetRax, 0,
        0xFFFFFFFFu, 0x40000ULL, (uint64_t)OutLen, RetLenUc);
    Res.Status = (NTSTATUS)(uint32_t)RetRax;
    uint32_t RetBytes = *RetLenHost;
    if (RetBytes > OutLen) RetBytes = OutLen;
    Res.ReturnLength = RetBytes;
    if (OutHost && RetBytes > 0) Res.ReplyBytes.assign(OutHost, OutHost + RetBytes);
    SafeFreePool(Uc, InUc);
    SafeFreePool(Uc, OutUc);
    SafeFreePool(Uc, RetLenUc);
    return Res;
}

NTSTATUS DispatchPortDisconnect(const std::wstring& PortName, uint64_t ClientPortUc) {
    uint64_t DisCb = 0, ConnCookie = 0, ResolvedCp = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltPortMu);
        ResolvedCp = ClientPortUc;
        if (!ResolvedCp && !PortName.empty()) {
            uint64_t SpUc = FindServerPortByNameLocked(PortName);
            if (SpUc && !gFltServerPorts[SpUc].ClientPorts.empty()) ResolvedCp = gFltServerPorts[SpUc].ClientPorts.back();
        }
        auto Cit = gFltClientPorts.find(ResolvedCp);
        if (Cit == gFltClientPorts.end()) return kStatusPortDisconnected;
        uint64_t SpUc = Cit->second.ServerPortUc;
        ConnCookie = Cit->second.ConnectionCookie;
        gFltClientPorts.erase(Cit);
        if (auto Sit = gFltServerPorts.find(SpUc); Sit != gFltServerPorts.end()) {
            DisCb = Sit->second.DisconnectNotifyCb;
            auto& V = Sit->second.ClientPorts;
            V.erase(std::remove(V.begin(), V.end(), ResolvedCp), V.end());
        }
    }
    if (DisCb != 0) {
        uint64_t RetRax = 0;
        UnicornEmu::InvokeGuestFunction(DisCb, ConnCookie, 0, 0, 0, 1, &RetRax, 0);
    }
    SafeFreePool(CurrentUc(), ResolvedCp);
    return STATUS_SUCCESS;
}

} // namespace FltMgr

namespace FltDetail {

void RegisterCommAndContextExports() {
    RegisterFltExport("FltCreateCommunicationPort", (PVOID)h_FltCreateCommunicationPort);
    RegisterFltExport("FltCloseCommunicationPort", (PVOID)h_FltCloseCommunicationPort);
    RegisterFltExport("FltCloseClientPort", (PVOID)h_FltCloseClientPort);
    RegisterFltExport("FltSendMessage", (PVOID)h_FltSendMessage);
    RegisterFltExport("FltAllocateContext", (PVOID)h_FltAllocateContext);
    RegisterFltExport("FltReferenceContext", (PVOID)h_FltReferenceContext);
    RegisterFltExport("FltReleaseContext", (PVOID)h_FltReleaseContext);
    RegisterFltExport("FltDeleteContext", (PVOID)h_FltDeleteContext);
    RegisterFltExport("FltSetVolumeContext", (PVOID)h_FltSetVolumeContext);
    RegisterFltExport("FltGetVolumeContext", (PVOID)h_FltGetVolumeContext);
    RegisterFltExport("FltSetInstanceContext", (PVOID)h_FltSetInstanceContext);
    RegisterFltExport("FltGetInstanceContext", (PVOID)h_FltGetInstanceContext);
    RegisterFltExport("FltSetFileContext", (PVOID)h_FltSetFileContext);
    RegisterFltExport("FltGetFileContext", (PVOID)h_FltGetFileContext);
    RegisterFltExport("FltSetStreamContext", (PVOID)h_FltSetStreamContext);
    RegisterFltExport("FltGetStreamContext", (PVOID)h_FltGetStreamContext);
    RegisterFltExport("FltSetStreamHandleContext", (PVOID)h_FltSetStreamHandleContext);
    RegisterFltExport("FltGetStreamHandleContext", (PVOID)h_FltGetStreamHandleContext);
}

void RegisterFileAndWorkItemExports() {
    RegisterFltExport("FltGetFileNameInformation", (PVOID)h_FltGetFileNameInformation);
    RegisterFltExport("FltGetFileNameInformationUnsafe", (PVOID)h_FltGetFileNameInformationUnsafe);
    RegisterFltExport("FltParseFileNameInformation", (PVOID)h_FltParseFileNameInformation);
    RegisterFltExport("FltReferenceFileNameInformation", (PVOID)h_FltReferenceFileNameInformation);
    RegisterFltExport("FltReleaseFileNameInformation", (PVOID)h_FltReleaseFileNameInformation);
    RegisterFltExport("FltClose", (PVOID)h_FltClose);
    RegisterFltExport("FltCreateFile", (PVOID)h_FltCreateFile);
    RegisterFltExport("FltCreateFileEx", (PVOID)h_FltCreateFileEx);
    RegisterFltExport("FltReadFile", (PVOID)h_FltReadFile);
    RegisterFltExport("FltWriteFile", (PVOID)h_FltWriteFile);
    RegisterFltExport("FltQueryInformationFile", (PVOID)h_FltQueryInformationFile);
    RegisterFltExport("FltSetInformationFile", (PVOID)h_FltSetInformationFile);
    RegisterFltExport("FltAllocateGenericWorkItem", (PVOID)h_FltAllocateGenericWorkItem);
    RegisterFltExport("FltQueueGenericWorkItem", (PVOID)h_FltQueueGenericWorkItem);
    RegisterFltExport("FltFreeGenericWorkItem", (PVOID)h_FltFreeGenericWorkItem);
}

} // namespace FltDetail
