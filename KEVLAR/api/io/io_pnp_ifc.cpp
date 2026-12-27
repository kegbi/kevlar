#include "include/common.h"
#include "io_device.h"
#include "api/nt/nt_registry.h"
#include "core/process/unicorn_threading.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <cwctype>
#include <mutex>
#include <ostream>
#include <sstream>
#include <vector>

namespace {

// {CB3A4004-46F0-11D0-B08F-00609713053F}
constexpr GUID kGuidDeviceInterfaceArrival = {
    0xCB3A4004u, 0x46F0u, 0x11D0u, { 0xB0, 0x8F, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3F }
};
// {CB3A4005-46F0-11D0-B08F-00609713053F}
constexpr GUID kGuidDeviceInterfaceRemoval = {
    0xCB3A4005u, 0x46F0u, 0x11D0u, { 0xB0, 0x8F, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3F }
};
// {CB3A4008-46F0-11D0-B08F-00609713053F}
constexpr GUID kGuidTargetDeviceRemoveComplete = {
    0xCB3A4008u, 0x46F0u, 0x11D0u, { 0xB0, 0x8F, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3F }
};

constexpr uint32_t kEventCategoryHardwareProfileChange = 1u;
constexpr uint32_t kEventCategoryDeviceInterfaceChange = 2u;
constexpr uint32_t kEventCategoryTargetDeviceChange    = 3u;
constexpr ULONG kPnpNotifyIncludeExistingInterfaces    = 0x00000001u;
constexpr ULONG kDeviceInterfaceIncludeNonActive       = 0x00000001u;
constexpr uint64_t kPnpEntryMagic                      = 0x59544E504E50564BULL; // 'KVPNPNTY'

#pragma pack(push, 8)
struct KevlarDeviceInterfaceChangeNotification {
    USHORT Version;              // +0x00
    USHORT Size;                 // +0x02
    GUID Event;                  // +0x04
    GUID InterfaceClassGuid;     // +0x14
    uint64_t SymbolicLinkNameUc; // +0x28
};
static_assert(sizeof(KevlarDeviceInterfaceChangeNotification) == 0x30,
    "x64 DEVICE_INTERFACE_CHANGE_NOTIFICATION must be 0x30 bytes");

struct KevlarTargetDeviceRemovalNotification {
    USHORT Version;              // +0x00
    USHORT Size;                 // +0x02
    GUID Event;                  // +0x04
    uint64_t FileObjectUc;       // +0x18
};
static_assert(sizeof(KevlarTargetDeviceRemovalNotification) == 0x20,
    "x64 TARGET_DEVICE_REMOVAL_NOTIFICATION must be 0x20 bytes");
#pragma pack(pop)

struct DeviceInterfaceRecord {
    uint64_t PdoUc = 0;
    GUID ClassGuid{};
    std::wstring RefString;
    std::wstring NormRef;
    std::wstring SymbolicLink; // Canonical \??\ROOT#...
    std::wstring NormLink;     // Lowercase normalized key
    bool Enabled = false;
};

struct PnpNotificationRecord {
    uint64_t EntryUc = 0;
    uint32_t EventCategory = 0;
    ULONG EventCategoryFlags = 0;
    GUID InterfaceClassGuid{};
    uint64_t TargetFileObjectUc = 0;
    uint64_t DriverObjectUc = 0;
    uint64_t CallbackRoutineUc = 0;
    uint64_t ContextUc = 0;
    bool Unregistered = false;
    uint32_t ActiveCount = 0;
    std::vector<DWORD> ActiveHostTids;
};

std::mutex gPnpMu;
std::condition_variable gPnpCv;
std::vector<DeviceInterfaceRecord> gDeviceInterfaces;
std::vector<PnpNotificationRecord> gPnpNotifications;

uc_engine* GetActivePnpEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

uint64_t ReadCurrentGuestCallerRva(uc_engine* Uc) {
    if (!Uc) return 0;
    uint64_t Rsp = 0, RetVa = 0;
    if (uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) != UC_ERR_OK || !Rsp) return 0;
    if (const void* HostP = UnicornMem::ResolveGuestToHost(Rsp)) memcpy(&RetVa, HostP, sizeof(RetVa));
    else if (uc_mem_read(Uc, Rsp, &RetVa, sizeof(RetVa)) != UC_ERR_OK) return 0;
    return (RetVa >= DRIVER_BASE_UC && RetVa < DRIVER_BASE_UC + 0x10000000ULL) ? (RetVa - DRIVER_BASE_UC) : 0;
}

bool ReadGuestBytes(uint64_t GuestVa, void* Dst, size_t Size) {
    if (!GuestVa || !Dst || Size == 0) return false;
    auto* Uc = GetActivePnpEngine();
    uint8_t* Out = static_cast<uint8_t*>(Dst);
    for (size_t Done = 0; Done < Size; ) {
        const uint64_t CurVa = GuestVa + Done;
        const size_t Chunk = (std::min)(Size - Done, (size_t)(0x1000ULL - (CurVa & 0xFFFULL)));
        if (const void* HostP = UnicornMem::ResolveGuestToHost(CurVa)) memcpy(Out + Done, HostP, Chunk);
        else if (!Uc || uc_mem_read(Uc, CurVa, Out + Done, Chunk) != UC_ERR_OK) return false;
        Done += Chunk;
    }
    return true;
}

bool WriteGuestBytes(uint64_t GuestVa, const void* Src, size_t Size) {
    if (!GuestVa || !Src || Size == 0) return false;
    auto* Uc = GetActivePnpEngine();
    const uint8_t* In = static_cast<const uint8_t*>(Src);
    for (size_t Done = 0; Done < Size; ) {
        const uint64_t CurVa = GuestVa + Done;
        const size_t Chunk = (std::min)(Size - Done, (size_t)(0x1000ULL - (CurVa & 0xFFFULL)));
        if (void* HostP = UnicornMem::ResolveGuestToHost(CurVa)) memcpy(HostP, In + Done, Chunk);
        else if (!Uc || uc_mem_write(Uc, CurVa, In + Done, Chunk) != UC_ERR_OK) return false;
        Done += Chunk;
    }
    return true;
}

bool ReadGuestUnicodeString(PUNICODE_STRING GuestUs, std::wstring& OutStr, UNICODE_STRING* OutHeader = nullptr) {
    OutStr.clear();
    if (!GuestUs) return false;
    UNICODE_STRING Hdr{};
    if (!ReadGuestBytes((uint64_t)GuestUs, &Hdr, sizeof(Hdr))) return false;
    if (OutHeader) *OutHeader = Hdr;
    if (Hdr.Length == 0) return true;
    if (!Hdr.Buffer || (Hdr.Length % sizeof(wchar_t)) != 0) return false;
    OutStr.resize(Hdr.Length / sizeof(wchar_t));
    return ReadGuestBytes((uint64_t)Hdr.Buffer, OutStr.data(), Hdr.Length);
}

NTSTATUS AllocateGuestUnicodeStringOut(PUNICODE_STRING GuestUs, const std::wstring& Value, ULONG Tag) {
    if (!GuestUs) return STATUS_INVALID_PARAMETER;
    UNICODE_STRING Probe{};
    if (!ReadGuestBytes((uint64_t)GuestUs, &Probe, sizeof(Probe))) return STATUS_INVALID_PARAMETER;
    auto* Uc = GetActivePnpEngine();
    if (!Uc) return (NTSTATUS)0xC000009AL;
    const size_t ByteLen = Value.size() * sizeof(wchar_t);
    if (ByteLen > 0xFFFCu) return STATUS_INVALID_PARAMETER;
    const size_t AllocBytes = ByteLen + sizeof(wchar_t);
    const uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, AllocBytes, Tag);
    auto* HostBuf = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !HostBuf) return (NTSTATUS)0xC000009AL;
    memset(HostBuf, 0, AllocBytes);
    if (ByteLen > 0) memcpy(HostBuf, Value.data(), ByteLen);
    UNICODE_STRING OutHdr{ (USHORT)ByteLen, (USHORT)AllocBytes, (PWSTR)BufUc };
    if (!WriteGuestBytes((uint64_t)GuestUs, &OutHdr, sizeof(OutHdr))) {
        UnicornMem::FreePool(Uc, BufUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

std::wstring NormalizeInterfaceLinkKey(const std::wstring& Raw) {
    std::wstring Out = Raw;
    while (Out.size() > 1 && (Out.back() == L'\\' || Out.back() == L'/'))
        Out.pop_back();
    if (_wcsnicmp(Out.c_str(), L"\\DosDevices\\", 12) == 0)
        Out = L"\\??\\" + Out.substr(12);
    else if (_wcsnicmp(Out.c_str(), L"\\GLOBAL??\\", 10) == 0)
        Out = L"\\??\\" + Out.substr(10);
    else if (_wcsnicmp(Out.c_str(), L"\\\\?\\", 4) == 0)
        Out = L"\\??\\" + Out.substr(4);
    else if (_wcsnicmp(Out.c_str(), L"\\\\.\\", 4) == 0)
        Out = L"\\??\\" + Out.substr(4);
    for (wchar_t& C : Out)
        C = (wchar_t)towlower(C);
    return Out;
}

std::wstring LowerWide(const std::wstring& S) {
    std::wstring Out = S;
    for (wchar_t& C : Out)
        C = (wchar_t)towlower(C);
    return Out;
}

bool AreGuidsEqual(const GUID& A, const GUID& B) {
    return memcmp(&A, &B, sizeof(GUID)) == 0;
}

std::wstring FormatGuidWide(const GUID& G) {
    wchar_t Buf[64] = {};
    swprintf_s(Buf,
        L"{%08lx-%04hx-%04hx-%02hhx%02hhx-%02hhx%02hhx%02hhx%02hhx%02hhx%02hhx}",
        G.Data1, G.Data2, G.Data3,
        G.Data4[0], G.Data4[1], G.Data4[2], G.Data4[3],
        G.Data4[4], G.Data4[5], G.Data4[6], G.Data4[7]);
    return Buf;
}

std::string EncodeGuidHex(const GUID& G) {
    char Buf[64] = {};
    const auto* B = reinterpret_cast<const uint8_t*>(&G);
    for (size_t I = 0; I < sizeof(GUID); ++I) {
        snprintf(Buf + I * 2, 3, "%02x", B[I]);
    }
    return Buf;
}

bool DecodeGuidHex(const std::string& Hex, GUID& OutG) {
    if (Hex.size() != sizeof(GUID) * 2)
        return false;
    auto* B = reinterpret_cast<uint8_t*>(&OutG);
    for (size_t I = 0; I < sizeof(GUID); ++I) {
        char Pair[3] = { Hex[I * 2], Hex[I * 2 + 1], 0 };
        char* EndP = nullptr;
        unsigned long V = strtoul(Pair, &EndP, 16);
        if (!EndP || *EndP != '\0')
            return false;
        B[I] = (uint8_t)V;
    }
    return true;
}

std::string EncodeWstrHex(const std::wstring& W) {
    if (W.empty())
        return "-";
    std::string Out;
    Out.reserve(W.size() * 4);
    char Buf[8] = {};
    for (wchar_t C : W) {
        snprintf(Buf, sizeof(Buf), "%04x", (unsigned)(uint16_t)C);
        Out += Buf;
    }
    return Out;
}

std::wstring DecodeWstrHex(const std::string& Hex) {
    if (Hex.empty() || Hex == "-" || (Hex.size() % 4) != 0)
        return {};
    std::wstring Out;
    Out.reserve(Hex.size() / 4);
    for (size_t I = 0; I < Hex.size(); I += 4) {
        char Quad[5] = { Hex[I], Hex[I + 1], Hex[I + 2], Hex[I + 3], 0 };
        Out.push_back((wchar_t)(uint16_t)strtoul(Quad, nullptr, 16));
    }
    return Out;
}

void InvokeRegisteredPnpCallbackBlock(
    uc_engine* Uc, uint64_t EntryUc, uint64_t CallbackRoutineUc, uint64_t ContextUc, uint64_t BlockUc)
{
    const DWORD CurTid = GetCurrentThreadId();
    bool MarkedActive = false;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (auto& Rec : gPnpNotifications) {
            if (Rec.EntryUc == EntryUc && !Rec.Unregistered) {
                Rec.ActiveCount++;
                Rec.ActiveHostTids.push_back(CurTid);
                MarkedActive = true;
                break;
            }
        }
    }
    if (!MarkedActive) return;

    uint64_t RetVal = 0;
    const uint64_t CallerRva = ReadCurrentGuestCallerRva(Uc);
    UnicornEmu::InvokeGuestFunction(CallbackRoutineUc, BlockUc, ContextUc, 0, 0, 2, &RetVal, 0 /*PASSIVE_LEVEL*/);
    KevlarTelemetry::RecordCallback("PlugPlayNotification", CallbackRoutineUc, CallerRva, "executed");

    bool FreeDeferredEntry = false;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (auto It = gPnpNotifications.begin(); It != gPnpNotifications.end(); ++It) {
            if (It->EntryUc == EntryUc) {
                auto TidIt = std::find(It->ActiveHostTids.begin(), It->ActiveHostTids.end(), CurTid);
                if (TidIt != It->ActiveHostTids.end()) It->ActiveHostTids.erase(TidIt);
                if (It->ActiveCount > 0) It->ActiveCount--;
                if (It->Unregistered && It->ActiveCount == 0) {
                    FreeDeferredEntry = true;
                    gPnpNotifications.erase(It);
                }
                break;
            }
        }
    }
    gPnpCv.notify_all();
    if (FreeDeferredEntry) {
        if (auto* HostEntry = (uint64_t*)UnicornMem::UcToHost(EntryUc)) HostEntry[0] = 0;
        if (UnicornMem::IsTracked(EntryUc)) UnicornMem::FreePool(Uc, EntryUc);
    }
}

void InvokeSingleDeviceInterfaceCallback(
    uint64_t EntryUc, uint64_t CallbackRoutineUc, uint64_t ContextUc,
    const GUID& EventGuid, const GUID& ClassGuid, const std::wstring& SymLink)
{
    if (!CallbackRoutineUc || KevlarGlobal::StopRequested) return;
    auto* Uc = GetActivePnpEngine();
    if (!Uc) return;

    const size_t StrBytes = SymLink.size() * sizeof(wchar_t);
    const size_t TotalAlloc =
        sizeof(KevlarDeviceInterfaceChangeNotification) + sizeof(UNICODE_STRING) + StrBytes + sizeof(wchar_t) + 16u;
    const uint64_t BlockUc = UnicornMem::AllocatePoolWithTag(Uc, TotalAlloc, 'cPnP');
    auto* HostBlock = BlockUc ? (uint8_t*)UnicornMem::UcToHost(BlockUc) : nullptr;
    if (!BlockUc || !HostBlock) return;

    memset(HostBlock, 0, TotalAlloc);
    const uint64_t UsUc = BlockUc + sizeof(KevlarDeviceInterfaceChangeNotification);
    const uint64_t StrUc = UsUc + sizeof(UNICODE_STRING);

    auto* Notif = reinterpret_cast<KevlarDeviceInterfaceChangeNotification*>(HostBlock);
    Notif->Version = 1;
    Notif->Size = (USHORT)sizeof(KevlarDeviceInterfaceChangeNotification);
    Notif->Event = EventGuid;
    Notif->InterfaceClassGuid = ClassGuid;
    Notif->SymbolicLinkNameUc = UsUc;

    auto* Us = reinterpret_cast<UNICODE_STRING*>(HostBlock + sizeof(KevlarDeviceInterfaceChangeNotification));
    Us->Length = (USHORT)StrBytes;
    Us->MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    Us->Buffer = (PWSTR)StrUc;
    if (StrBytes > 0) {
        memcpy(HostBlock + sizeof(KevlarDeviceInterfaceChangeNotification) + sizeof(UNICODE_STRING), SymLink.data(), StrBytes);
    }

    InvokeRegisteredPnpCallbackBlock(Uc, EntryUc, CallbackRoutineUc, ContextUc, BlockUc);
    UnicornMem::FreePool(Uc, BlockUc);
}

void InvokeTargetDeviceRemoveCallback(
    uint64_t EntryUc, uint64_t CallbackRoutineUc, uint64_t ContextUc, uint64_t FileObjUc)
{
    if (!CallbackRoutineUc || KevlarGlobal::StopRequested) return;
    auto* Uc = GetActivePnpEngine();
    if (!Uc) return;
    const uint64_t BlockUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(KevlarTargetDeviceRemovalNotification), 'tPnP');
    auto* Notif = BlockUc ? (KevlarTargetDeviceRemovalNotification*)UnicornMem::UcToHost(BlockUc) : nullptr;
    if (!BlockUc || !Notif) return;
    memset(Notif, 0, sizeof(*Notif));
    Notif->Version = 1;
    Notif->Size = (USHORT)sizeof(KevlarTargetDeviceRemovalNotification);
    Notif->Event = kGuidTargetDeviceRemoveComplete;
    Notif->FileObjectUc = FileObjUc;
    InvokeRegisteredPnpCallbackBlock(Uc, EntryUc, CallbackRoutineUc, ContextUc, BlockUc);
    UnicornMem::FreePool(Uc, BlockUc);
}

void DispatchDeviceInterfaceChangeEvent(const GUID& ClassGuid, const std::wstring& SymLink, bool Arrival) {
    struct TargetCb { uint64_t EntryUc, CallbackUc, ContextUc; };
    std::vector<TargetCb> Targets;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (const auto& Rec : gPnpNotifications) {
            if (!Rec.Unregistered &&
                Rec.EventCategory == kEventCategoryDeviceInterfaceChange &&
                AreGuidsEqual(Rec.InterfaceClassGuid, ClassGuid)) {
                Targets.push_back({ Rec.EntryUc, Rec.CallbackRoutineUc, Rec.ContextUc });
            }
        }
    }
    const GUID& EvGuid = Arrival ? kGuidDeviceInterfaceArrival : kGuidDeviceInterfaceRemoval;
    for (const auto& T : Targets) {
        InvokeSingleDeviceInterfaceCallback(T.EntryUc, T.CallbackUc, T.ContextUc, EvGuid, ClassGuid, SymLink);
    }
}

} // namespace

NTSTATUS h_IoRegisterDeviceInterface(
    _DEVICE_OBJECT* PhysicalDeviceObject,
    const GUID* InterfaceClassGuid,
    PUNICODE_STRING ReferenceString,
    PUNICODE_STRING SymbolicLinkName)
{
    if (!PhysicalDeviceObject || !InterfaceClassGuid || !SymbolicLinkName)
        return STATUS_INVALID_PARAMETER;
    const uint64_t PdoUc = (uint64_t)PhysicalDeviceObject;
    const auto* HostPdo = (const _DEVICE_OBJECT*)UnicornMem::UcToHost(PdoUc);
    if (!HostPdo || HostPdo->Type != 3)
        return STATUS_INVALID_PARAMETER;

    GUID ClassGuid{};
    if (!ReadGuestBytes((uint64_t)InterfaceClassGuid, &ClassGuid, sizeof(ClassGuid)))
        return STATUS_INVALID_PARAMETER;

    std::wstring RefStr;
    if (ReferenceString) {
        if (!ReadGuestUnicodeString(ReferenceString, RefStr))
            return STATUS_INVALID_PARAMETER;
        for (wchar_t C : RefStr) {
            if (C == L'\\' || C == L'/')
                return (NTSTATUS)0xC0000010L; // STATUS_INVALID_DEVICE_REQUEST per WDK
        }
    }

    const std::wstring NormRef = LowerWide(RefStr);
    std::wstring FinalLink;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (const auto& Existing : gDeviceInterfaces) {
            if (Existing.PdoUc == PdoUc &&
                AreGuidsEqual(Existing.ClassGuid, ClassGuid) &&
                Existing.NormRef == NormRef) {
                FinalLink = Existing.SymbolicLink;
                break;
            }
        }
        if (FinalLink.empty()) {
            wchar_t PdoTag[48] = {};
            swprintf_s(PdoTag, L"ROOT#KEVLAR_PDO_%llX#0000#", (unsigned long long)PdoUc);
            FinalLink = std::wstring(L"\\??\\") + PdoTag + FormatGuidWide(ClassGuid);
            if (!RefStr.empty()) {
                FinalLink += L"\\" + RefStr;
            }
            DeviceInterfaceRecord Rec{};
            Rec.PdoUc = PdoUc;
            Rec.ClassGuid = ClassGuid;
            Rec.RefString = RefStr;
            Rec.NormRef = NormRef;
            Rec.SymbolicLink = FinalLink;
            Rec.NormLink = NormalizeInterfaceLinkKey(FinalLink);
            Rec.Enabled = false;
            gDeviceInterfaces.push_back(std::move(Rec));
        }
    }

    NTSTATUS St = AllocateGuestUnicodeStringOut(SymbolicLinkName, FinalLink, 'lSfI');
    if (St >= 0) {
        Logger::Log("{GRN}\tIoRegisterDeviceInterface: PDO=0x%llx -> %ls{RESET}\n", PdoUc, FinalLink.c_str());
    }
    return St;
}

NTSTATUS h_IoSetDeviceInterfaceState(PUNICODE_STRING SymbolicLinkName, BOOLEAN Enable) {
    if (!SymbolicLinkName)
        return STATUS_INVALID_PARAMETER;
    std::wstring LinkStr;
    if (!ReadGuestUnicodeString(SymbolicLinkName, LinkStr) || LinkStr.empty())
        return STATUS_INVALID_PARAMETER;

    const std::wstring NormKey = NormalizeInterfaceLinkKey(LinkStr);
    GUID MatchedGuid{};
    std::wstring CanonicalLink;
    bool Found = false;
    bool WasEnabled = false;
    bool ChangedState = false;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (auto& Rec : gDeviceInterfaces) {
            if (Rec.NormLink == NormKey) {
                Found = true;
                WasEnabled = Rec.Enabled;
                MatchedGuid = Rec.ClassGuid;
                CanonicalLink = Rec.SymbolicLink;
                const bool WantEnable = (Enable != FALSE);
                if (Rec.Enabled != WantEnable) {
                    Rec.Enabled = WantEnable;
                    ChangedState = true;
                }
                break;
            }
        }
    }

    if (!Found) {
        // Real ntoskrnl!IoSetDeviceInterfaceState masks negative statuses to STATUS_SUCCESS when Enable == FALSE.
        return (Enable != FALSE) ? (NTSTATUS)0xC0000034L /*STATUS_OBJECT_NAME_NOT_FOUND*/ : STATUS_SUCCESS;
    }

    if (Enable != FALSE) {
        if (WasEnabled) {
            return (NTSTATUS)0x40000000L; // STATUS_OBJECT_NAME_EXISTS (no duplicate arrival notification)
        }
        if (ChangedState) {
            Logger::Log("{GRN}\tIoSetDeviceInterfaceState(ENABLE): %ls{RESET}\n", CanonicalLink.c_str());
            DispatchDeviceInterfaceChangeEvent(MatchedGuid, CanonicalLink, /*Arrival=*/true);
        }
        return STATUS_SUCCESS;
    }

    if (ChangedState) {
        Logger::Log("{CYN}\tIoSetDeviceInterfaceState(DISABLE): %ls{RESET}\n", CanonicalLink.c_str());
        DispatchDeviceInterfaceChangeEvent(MatchedGuid, CanonicalLink, /*Arrival=*/false);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoGetDeviceInterfaces(
    const GUID* InterfaceClassGuid,
    _DEVICE_OBJECT* PhysicalDeviceObject,
    ULONG Flags,
    wchar_t** SymbolicLinkList)
{
    if (!SymbolicLinkList)
        return STATUS_INVALID_PARAMETER;
    uint64_t NullPtrVal = 0;
    if (!WriteGuestBytes((uint64_t)SymbolicLinkList, &NullPtrVal, sizeof(NullPtrVal)))
        return STATUS_INVALID_PARAMETER;
    if (!InterfaceClassGuid || (Flags & ~kDeviceInterfaceIncludeNonActive) != 0)
        return STATUS_INVALID_PARAMETER;

    GUID ClassGuid{};
    if (!ReadGuestBytes((uint64_t)InterfaceClassGuid, &ClassGuid, sizeof(ClassGuid)))
        return STATUS_INVALID_PARAMETER;

    const uint64_t FilterPdoUc = (uint64_t)PhysicalDeviceObject;
    if (FilterPdoUc != 0) {
        const auto* HostPdo = (const _DEVICE_OBJECT*)UnicornMem::UcToHost(FilterPdoUc);
        if (!HostPdo || HostPdo->Type != 3)
            return STATUS_INVALID_PARAMETER;
    }

    const bool IncludeInactive = (Flags & kDeviceInterfaceIncludeNonActive) != 0;
    std::vector<std::wstring> Matches;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (const auto& Rec : gDeviceInterfaces) {
            if (!AreGuidsEqual(Rec.ClassGuid, ClassGuid))
                continue;
            if (FilterPdoUc != 0 && Rec.PdoUc != FilterPdoUc)
                continue;
            if (!IncludeInactive && !Rec.Enabled)
                continue;
            Matches.push_back(Rec.SymbolicLink);
        }
    }

    // WDK contract: on STATUS_SUCCESS, *SymbolicLinkList always points to a pool-allocated MULTI_SZ
    // buffer (a single L'\0' when zero interfaces match) that the caller frees via ExFreePool.
    size_t TotalWChars = 1; // Final MULTI_SZ terminating NUL
    for (const auto& S : Matches) {
        TotalWChars += S.size() + 1;
    }
    const size_t AllocBytes = TotalWChars * sizeof(wchar_t);
    auto* Uc = GetActivePnpEngine();
    if (!Uc)
        return (NTSTATUS)0xC000009AL;
    const uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, AllocBytes, 'lGfI');
    auto* HostW = BufUc ? (wchar_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !HostW)
        return (NTSTATUS)0xC000009AL;

    memset(HostW, 0, AllocBytes);
    size_t Cursor = 0;
    for (const auto& S : Matches) {
        memcpy(HostW + Cursor, S.data(), S.size() * sizeof(wchar_t));
        Cursor += S.size();
        HostW[Cursor++] = L'\0';
    }
    HostW[Cursor] = L'\0';

    WriteGuestBytes((uint64_t)SymbolicLinkList, &BufUc, sizeof(BufUc));
    Logger::Log("{CYN}\tIoGetDeviceInterfaces: guid=%ls flags=0x%x -> %zu match(es) buf=0x%llx{RESET}\n",
        FormatGuidWide(ClassGuid).c_str(), Flags, Matches.size(), BufUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_IoGetDeviceInterfaceAlias(
    PUNICODE_STRING SymbolicLinkName,
    const GUID* AliasInterfaceClassGuid,
    PUNICODE_STRING AliasSymbolicLinkName)
{
    if (!SymbolicLinkName || !AliasInterfaceClassGuid || !AliasSymbolicLinkName)
        return STATUS_INVALID_PARAMETER;

    std::wstring InputLink;
    if (!ReadGuestUnicodeString(SymbolicLinkName, InputLink) || InputLink.empty())
        return STATUS_INVALID_PARAMETER;

    GUID AliasGuid{};
    if (!ReadGuestBytes((uint64_t)AliasInterfaceClassGuid, &AliasGuid, sizeof(AliasGuid)))
        return STATUS_INVALID_PARAMETER;

    const std::wstring NormIn = NormalizeInterfaceLinkKey(InputLink);
    std::wstring AliasLink;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        uint64_t SourcePdoUc = 0;
        std::wstring SourceNormRef;
        bool FoundSource = false;
        for (const auto& Rec : gDeviceInterfaces) {
            if (Rec.NormLink == NormIn) {
                SourcePdoUc = Rec.PdoUc;
                SourceNormRef = Rec.NormRef;
                FoundSource = true;
                break;
            }
        }
        if (!FoundSource)
            return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND

        for (const auto& Rec : gDeviceInterfaces) {
            if (Rec.PdoUc == SourcePdoUc &&
                AreGuidsEqual(Rec.ClassGuid, AliasGuid) &&
                Rec.NormRef == SourceNormRef) {
                AliasLink = Rec.SymbolicLink;
                break;
            }
        }
    }

    if (AliasLink.empty())
        return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND

    return AllocateGuestUnicodeStringOut(AliasSymbolicLinkName, AliasLink, 'aAfI');
}

NTSTATUS h_IoOpenDeviceInterfaceRegistryKey(
    PUNICODE_STRING SymbolicLinkName,
    ACCESS_MASK DesiredAccess,
    PHANDLE DeviceInterfaceRegKey)
{
    if (!SymbolicLinkName || !DeviceInterfaceRegKey)
        return STATUS_INVALID_PARAMETER;
    uint64_t ZeroH = 0;
    if (!WriteGuestBytes((uint64_t)DeviceInterfaceRegKey, &ZeroH, sizeof(ZeroH)))
        return STATUS_INVALID_PARAMETER;

    std::wstring InputLink;
    if (!ReadGuestUnicodeString(SymbolicLinkName, InputLink) || InputLink.empty())
        return STATUS_INVALID_PARAMETER;

    const std::wstring NormIn = NormalizeInterfaceLinkKey(InputLink);
    GUID ClassGuid{};
    uint64_t PdoUc = 0;
    std::wstring RefToken;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (const auto& Rec : gDeviceInterfaces) {
            if (Rec.NormLink == NormIn) {
                Found = true;
                ClassGuid = Rec.ClassGuid;
                PdoUc = Rec.PdoUc;
                RefToken = Rec.NormRef;
                break;
            }
        }
    }
    if (!Found)
        return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND

    for (wchar_t& C : RefToken) {
        if (C == L'\\' || C == L'/' || C == L':' || C == L'?' ||
            C == L'*' || C == L'<' || C == L'>' || C == L'|' || C == L'"') {
            C = L'#';
        }
    }
    wchar_t InstBuf[64] = {};
    swprintf_s(InstBuf, L"###PDO_%llX", (unsigned long long)PdoUc);
    std::wstring InstanceToken = InstBuf;
    if (!RefToken.empty()) {
        InstanceToken += L"#" + RefToken;
    }
    const std::wstring RegPath =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\" +
        FormatGuidWide(ClassGuid) + L"\\" + InstanceToken + L"\\Device Parameters";

    auto* Uc = GetActivePnpEngine();
    if (!Uc)
        return (NTSTATUS)0xC000009AL;
    const size_t PathBytes = RegPath.size() * sizeof(wchar_t);
    const size_t ScratchSz = sizeof(OBJECT_ATTRIBUTES) + sizeof(UNICODE_STRING) + PathBytes + sizeof(wchar_t) + 16u;
    const uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(Uc, ScratchSz, 'kRgI');
    auto* ScratchHost = ScratchUc ? (uint8_t*)UnicornMem::UcToHost(ScratchUc) : nullptr;
    if (!ScratchUc || !ScratchHost)
        return (NTSTATUS)0xC000009AL;

    memset(ScratchHost, 0, ScratchSz);
    const uint64_t UsUc = ScratchUc + sizeof(OBJECT_ATTRIBUTES);
    const uint64_t BufUc = UsUc + sizeof(UNICODE_STRING);
    auto* Oa = reinterpret_cast<OBJECT_ATTRIBUTES*>(ScratchHost);
    auto* Us = reinterpret_cast<UNICODE_STRING*>(ScratchHost + sizeof(OBJECT_ATTRIBUTES));
    Us->Length = (USHORT)PathBytes;
    Us->MaximumLength = (USHORT)(PathBytes + sizeof(wchar_t));
    Us->Buffer = (PWSTR)BufUc;
    memcpy(ScratchHost + sizeof(OBJECT_ATTRIBUTES) + sizeof(UNICODE_STRING), RegPath.data(), PathBytes);
    Oa->Length = sizeof(OBJECT_ATTRIBUTES);
    Oa->ObjectName = (PUNICODE_STRING)UsUc;
    Oa->Attributes = 0x00000240u; // OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE

    NTSTATUS St = h_ZwCreateKey(DeviceInterfaceRegKey, DesiredAccess, (OBJECT_ATTRIBUTES*)ScratchUc, 0, nullptr, 0, nullptr);
    UnicornMem::FreePool(Uc, ScratchUc);
    return St;
}

uint64_t IoResolveEnabledDeviceInterfaceTarget(const std::wstring& RawLink, std::wstring* OutTargetDeviceName) {
    if (RawLink.empty())
        return 0;
    const std::wstring Norm = NormalizeInterfaceLinkKey(RawLink);
    uint64_t PdoUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (const auto& Rec : gDeviceInterfaces) {
            if (Rec.Enabled && Rec.NormLink == Norm) {
                PdoUc = Rec.PdoUc;
                break;
            }
        }
    }
    if (!PdoUc)
        return 0;

    if (OutTargetDeviceName) {
        OutTargetDeviceName->clear();
        std::lock_guard<std::mutex> DevGuard(DeviceTracker::DeviceLock);
        for (const auto& D : DeviceTracker::Devices) {
            if (D.UcAddr == PdoUc && !D.DeviceName.empty()) {
                *OutTargetDeviceName = D.DeviceName;
                break;
            }
        }
        if (OutTargetDeviceName->empty()) {
            wchar_t Synth[64] = {};
            swprintf_s(Synth, L"\\Device\\NTPNP_PDO_%llX", (unsigned long long)PdoUc);
            *OutTargetDeviceName = Synth;
        }
    }
    return PdoUc;
}

void IoCleanupDeviceInterfacesForDevice(uint64_t DeletingDevUc) {
    if (!DeletingDevUc) return;
    struct TargetDevRemoveCb { uint64_t EntryUc, CallbackUc, ContextUc, FileObjUc; };
    std::vector<std::pair<GUID, std::wstring>> ToNotifyRemoval;
    std::vector<TargetDevRemoveCb> ToNotifyTargetRemove;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        for (auto It = gDeviceInterfaces.begin(); It != gDeviceInterfaces.end(); ) {
            if (It->PdoUc == DeletingDevUc) {
                if (It->Enabled) ToNotifyRemoval.emplace_back(It->ClassGuid, It->SymbolicLink);
                It = gDeviceInterfaces.erase(It);
            } else {
                ++It;
            }
        }
        for (const auto& Rec : gPnpNotifications) {
            if (Rec.Unregistered || Rec.EventCategory != kEventCategoryTargetDeviceChange || !Rec.TargetFileObjectUc)
                continue;
            const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost(Rec.TargetFileObjectUc);
            if (HostFo && (uint64_t)HostFo->DeviceObject == DeletingDevUc) {
                ToNotifyTargetRemove.push_back({ Rec.EntryUc, Rec.CallbackRoutineUc, Rec.ContextUc, Rec.TargetFileObjectUc });
            }
        }
    }
    for (const auto& [ClassGuid, Link] : ToNotifyRemoval) {
        DispatchDeviceInterfaceChangeEvent(ClassGuid, Link, /*Arrival=*/false);
    }
    for (const auto& T : ToNotifyTargetRemove) {
        InvokeTargetDeviceRemoveCallback(T.EntryUc, T.CallbackUc, T.ContextUc, T.FileObjUc);
    }
}

NTSTATUS h_IoRegisterPlugPlayNotification(
    uint32_t EventCategory,
    ULONG EventCategoryFlags,
    PVOID EventCategoryData,
    PVOID DriverObject,
    PVOID CallbackRoutine,
    PVOID Context,
    PVOID* NotificationEntry)
{
    if (!CallbackRoutine || !NotificationEntry)
        return STATUS_INVALID_PARAMETER;
    uint64_t ZeroOut = 0;
    if (!WriteGuestBytes((uint64_t)NotificationEntry, &ZeroOut, sizeof(ZeroOut)))
        return STATUS_INVALID_PARAMETER;
    if (!DriverObject)
        return STATUS_INVALID_PARAMETER;
    const auto* HostDrv = (const _DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)DriverObject);
    if (!HostDrv)
        return STATUS_INVALID_PARAMETER;
    if ((uint64_t)DriverObject != DRIVER_OBJ_BASE_UC && HostDrv->Type != 4)
        return (NTSTATUS)0xC0000024L; // STATUS_OBJECT_TYPE_MISMATCH

    if (EventCategory < kEventCategoryHardwareProfileChange || EventCategory > kEventCategoryTargetDeviceChange)
        return STATUS_INVALID_PARAMETER;
    if (EventCategory != kEventCategoryDeviceInterfaceChange && EventCategoryFlags != 0)
        return STATUS_INVALID_PARAMETER;
    if (EventCategory == kEventCategoryDeviceInterfaceChange &&
        (EventCategoryFlags & ~kPnpNotifyIncludeExistingInterfaces) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    GUID ClassGuid{};
    uint64_t TargetFileObjUc = 0;
    if (EventCategory == kEventCategoryDeviceInterfaceChange) {
        if (!EventCategoryData || !ReadGuestBytes((uint64_t)EventCategoryData, &ClassGuid, sizeof(ClassGuid)))
            return STATUS_INVALID_PARAMETER;
    } else if (EventCategory == kEventCategoryTargetDeviceChange) {
        const auto* HostFo = EventCategoryData
            ? (const _FILE_OBJECT*)UnicornMem::UcToHost((uint64_t)EventCategoryData)
            : nullptr;
        if (!HostFo)
            return STATUS_INVALID_PARAMETER;
        if (HostFo->Type != 5 /*IO_TYPE_FILE*/)
            return (NTSTATUS)0xC0000024L; // STATUS_OBJECT_TYPE_MISMATCH
        TargetFileObjUc = (uint64_t)EventCategoryData;
    }

    auto* Uc = GetActivePnpEngine();
    if (!Uc)
        return (NTSTATUS)0xC000009AL;
    const uint64_t EntryUc = UnicornMem::AllocatePoolWithTag(Uc, 32, 'nPnP');
    auto* HostEntry = EntryUc ? (uint64_t*)UnicornMem::UcToHost(EntryUc) : nullptr;
    if (!EntryUc || !HostEntry)
        return (NTSTATUS)0xC000009AL;

    HostEntry[0] = kPnpEntryMagic;
    HostEntry[1] = (uint64_t)CallbackRoutine;
    HostEntry[2] = (uint64_t)EventCategory;
    HostEntry[3] = (uint64_t)Context;

    std::vector<std::wstring> ExistingActiveLinks;
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        PnpNotificationRecord Rec{};
        Rec.EntryUc = EntryUc;
        Rec.EventCategory = EventCategory;
        Rec.EventCategoryFlags = EventCategoryFlags;
        Rec.InterfaceClassGuid = ClassGuid;
        Rec.TargetFileObjectUc = TargetFileObjUc;
        Rec.DriverObjectUc = (uint64_t)DriverObject;
        Rec.CallbackRoutineUc = (uint64_t)CallbackRoutine;
        Rec.ContextUc = (uint64_t)Context;
        gPnpNotifications.push_back(std::move(Rec));

        if (EventCategory == kEventCategoryDeviceInterfaceChange &&
            (EventCategoryFlags & kPnpNotifyIncludeExistingInterfaces) != 0) {
            for (const auto& Ifc : gDeviceInterfaces) {
                if (Ifc.Enabled && AreGuidsEqual(Ifc.ClassGuid, ClassGuid)) {
                    ExistingActiveLinks.push_back(Ifc.SymbolicLink);
                }
            }
        }
    }

    WriteGuestBytes((uint64_t)NotificationEntry, &EntryUc, sizeof(EntryUc));
    KevlarTelemetry::RecordCallback("PlugPlayNotification", (uint64_t)CallbackRoutine, ReadCurrentGuestCallerRva(Uc), "registered");
    Logger::Log("{GRN}\tIoRegisterPlugPlayNotification: cat=%u flags=0x%x data=%p drv=%p cb=%p ctx=%p -> entry=0x%llx{RESET}\n",
        EventCategory, EventCategoryFlags, EventCategoryData, DriverObject, CallbackRoutine, Context, EntryUc);

    for (const auto& Link : ExistingActiveLinks) {
        InvokeSingleDeviceInterfaceCallback(
            EntryUc, (uint64_t)CallbackRoutine, (uint64_t)Context, kGuidDeviceInterfaceArrival, ClassGuid, Link);
    }

    return STATUS_SUCCESS;
}

static NTSTATUS UnregisterPlugPlayNotificationInternal(PVOID NotificationEntry, bool WaitForCallbacks) {
    if (!NotificationEntry)
        return STATUS_INVALID_PARAMETER;
    const uint64_t EntryUc = (uint64_t)NotificationEntry;
    const DWORD CurTid = GetCurrentThreadId();
    bool FreeNow = false;

    {
        std::unique_lock<std::mutex> Lock(gPnpMu);
        auto It = std::find_if(gPnpNotifications.begin(), gPnpNotifications.end(),
            [EntryUc](const PnpNotificationRecord& R) { return R.EntryUc == EntryUc; });
        if (It == gPnpNotifications.end() || It->Unregistered)
            return STATUS_INVALID_PARAMETER;

        It->Unregistered = true;
        const bool SelfInCallback =
            std::find(It->ActiveHostTids.begin(), It->ActiveHostTids.end(), CurTid) != It->ActiveHostTids.end();

        if (WaitForCallbacks && !SelfInCallback) {
            gPnpCv.wait(Lock, [EntryUc]() {
                auto CurIt = std::find_if(gPnpNotifications.begin(), gPnpNotifications.end(),
                    [EntryUc](const PnpNotificationRecord& R) { return R.EntryUc == EntryUc; });
                return CurIt == gPnpNotifications.end() || CurIt->ActiveCount == 0;
            });
            It = std::find_if(gPnpNotifications.begin(), gPnpNotifications.end(),
                [EntryUc](const PnpNotificationRecord& R) { return R.EntryUc == EntryUc; });
        }

        if (It != gPnpNotifications.end() && It->ActiveCount == 0) {
            gPnpNotifications.erase(It);
            FreeNow = true;
        }
    }

    if (FreeNow) {
        if (auto* HostEntry = (uint64_t*)UnicornMem::UcToHost(EntryUc)) {
            HostEntry[0] = 0;
        }
        if (UnicornMem::IsTracked(EntryUc)) {
            UnicornMem::FreePool(GetActivePnpEngine(), EntryUc);
        }
    }
    Logger::Log("{CYN}\tIoUnregisterPlugPlayNotification%s: entry=0x%llx -> STATUS_SUCCESS{RESET}\n",
        WaitForCallbacks ? "Ex" : "", EntryUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_IoUnregisterPlugPlayNotification(PVOID NotificationEntry) {
    return UnregisterPlugPlayNotificationInternal(NotificationEntry, /*WaitForCallbacks=*/false);
}

NTSTATUS h_IoUnregisterPlugPlayNotificationEx(PVOID NotificationEntry) {
    return UnregisterPlugPlayNotificationInternal(NotificationEntry, /*WaitForCallbacks=*/true);
}

void IoExportPnpSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gPnpMu);
    for (const auto& Ifc : gDeviceInterfaces) {
        char Buf[512] = {};
        snprintf(Buf, sizeof(Buf), "dev_ifc\t0x%llx\t%s\t%u\t",
            (unsigned long long)Ifc.PdoUc, EncodeGuidHex(Ifc.ClassGuid).c_str(), Ifc.Enabled ? 1u : 0u);
        Out << Buf << EncodeWstrHex(Ifc.RefString) << "\t" << EncodeWstrHex(Ifc.SymbolicLink) << "\n";
    }
    for (const auto& Rec : gPnpNotifications) {
        if (Rec.Unregistered) continue;
        char Buf[512] = {};
        snprintf(Buf, sizeof(Buf), "pnp_notify\t0x%llx\t0x%x\t0x%x\t%s\t0x%llx\t0x%llx\t0x%llx\t0x%llx\n",
            (unsigned long long)Rec.EntryUc, (unsigned)Rec.EventCategory, (unsigned)Rec.EventCategoryFlags,
            EncodeGuidHex(Rec.InterfaceClassGuid).c_str(), (unsigned long long)Rec.TargetFileObjectUc,
            (unsigned long long)Rec.DriverObjectUc, (unsigned long long)Rec.CallbackRoutineUc, (unsigned long long)Rec.ContextUc);
        Out << Buf;
    }
}

void IoImportDeviceInterfaceSnapshotRow(
    uint64_t PdoUc, const std::string& GuidHex, bool Enabled, const std::string& RefHex, const std::string& LinkHex)
{
    GUID ClassGuid{};
    if (!PdoUc || !DecodeGuidHex(GuidHex, ClassGuid)) return;
    std::wstring Link = DecodeWstrHex(LinkHex);
    if (Link.empty()) return;
    std::wstring Ref = DecodeWstrHex(RefHex);
    DeviceInterfaceRecord Rec{ PdoUc, ClassGuid, Ref, LowerWide(Ref), Link, NormalizeInterfaceLinkKey(Link), Enabled };
    std::lock_guard<std::mutex> Guard(gPnpMu);
    gDeviceInterfaces.push_back(std::move(Rec));
}

void IoImportPnpNotifySnapshotRow(
    uint64_t EntryUc, uint32_t EventCategory, ULONG EventCategoryFlags, const std::string& GuidHex,
    uint64_t TargetFileObjUc, uint64_t DriverObjUc, uint64_t CallbackUc, uint64_t ContextUc)
{
    GUID ClassGuid{};
    if (!EntryUc || !CallbackUc || !DecodeGuidHex(GuidHex, ClassGuid)) return;
    PnpNotificationRecord Rec{};
    Rec.EntryUc = EntryUc;
    Rec.EventCategory = EventCategory;
    Rec.EventCategoryFlags = EventCategoryFlags;
    Rec.InterfaceClassGuid = ClassGuid;
    Rec.TargetFileObjectUc = TargetFileObjUc;
    Rec.DriverObjectUc = DriverObjUc;
    Rec.CallbackRoutineUc = CallbackUc;
    Rec.ContextUc = ContextUc;
    std::lock_guard<std::mutex> Guard(gPnpMu);
    gPnpNotifications.push_back(std::move(Rec));
}

void IoResetPnpAndDeviceInterfaces() {
    {
        std::lock_guard<std::mutex> Guard(gPnpMu);
        gDeviceInterfaces.clear();
        gPnpNotifications.clear();
    }
    IoResetControllerState();
}
