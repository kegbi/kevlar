#include "include/common.h"
#include "api/etw/etw_trace.h"
#include "core/exec/timing_spoof.h"
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

// Exact WDK x64 EVENT_DESCRIPTOR layout (0x10 bytes)
struct GuestEventDescriptor {
    uint16_t Id;
    uint8_t Version;
    uint8_t Channel;
    uint8_t Level;
    uint8_t Opcode;
    uint16_t Task;
    uint64_t Keyword;
};
static_assert(sizeof(GuestEventDescriptor) == 0x10, "EVENT_DESCRIPTOR must be 0x10 bytes");
static_assert(offsetof(GuestEventDescriptor, Level) == 0x04, "EVENT_DESCRIPTOR.Level offset");
static_assert(offsetof(GuestEventDescriptor, Keyword) == 0x08, "EVENT_DESCRIPTOR.Keyword offset");

// Exact WDK x64 EVENT_DATA_DESCRIPTOR layout (0x10 bytes)
struct GuestEventDataDescriptor {
    uint64_t Ptr;
    uint32_t Size;
    uint32_t Type;
};
static_assert(sizeof(GuestEventDataDescriptor) == 0x10, "EVENT_DATA_DESCRIPTOR must be 0x10 bytes");
static_assert(offsetof(GuestEventDataDescriptor, Size) == 0x08, "EVENT_DATA_DESCRIPTOR.Size offset");

constexpr uint32_t kMaxUserDataCount = 128u;
constexpr uint32_t kMaxEtwInfoBytes = 0x10000u; // 64 KiB
constexpr size_t kMaxEtwStringChars = 1024u;
constexpr uint32_t kMaxRateLimitedLogs = 64u;
constexpr uint32_t kEventProviderSetTraits = 2u;
constexpr uint32_t kMaxKnownInfoClass = 5u;

constexpr uint32_t kActivityCtrlGetId = 1u;
constexpr uint32_t kActivityCtrlSetId = 2u;
constexpr uint32_t kActivityCtrlCreateId = 3u;
constexpr uint32_t kActivityCtrlGetSetId = 4u;
constexpr uint32_t kActivityCtrlCreateSetId = 5u;

struct EtwRegistration {
    GUID ProviderId{};
    uint64_t EnableCallback = 0;
    uint64_t CallbackContext = 0;
    bool Enabled = false;
    uint8_t Level = 0;
    uint64_t MatchAnyKeyword = 0;
    uint64_t MatchAllKeyword = 0;
    bool IsClassic = false;
    std::vector<uint8_t> Traits;
    std::string ProviderName;
    uint64_t EventCount = 0;
};

// Leaf mutex: never invoke guest callbacks, allocate/free pool, or acquire PoolLock/EngineLock while held.
std::mutex gEtwMu;
std::unordered_map<uint64_t, EtwRegistration> gRegistrations;
uint64_t gNextRegHandle = 0xE7000001ULL;
std::atomic<uint32_t> gWriteLogCount{0};
std::atomic<uint64_t> gActivityCounter{1};
thread_local GUID gThreadActivityId{};

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

std::string ParseTraceLoggingProviderName(const std::vector<uint8_t>& Traits) {
    if (Traits.size() < 3) {
        return {};
    }
    uint16_t DeclaredSize = 0;
    memcpy(&DeclaredSize, Traits.data(), sizeof(DeclaredSize));
    size_t Limit = Traits.size();
    if (DeclaredSize >= 3 && DeclaredSize < Limit) {
        Limit = DeclaredSize;
    }
    std::string Out;
    Out.reserve(64);
    for (size_t I = 2; I < Limit && Out.size() < 128u; ++I) {
        uint8_t Ch = Traits[I];
        if (Ch == 0) {
            break;
        }
        Out.push_back((Ch >= 0x20u && Ch <= 0x7Eu) ? (char)Ch : '?');
    }
    return Out;
}

GUID GenerateActivityGuid() {
    uint64_t Seq = gActivityCounter.fetch_add(1, std::memory_order_relaxed);
    uint64_t Ts = (uint64_t)GetVirtualSystemTime100Ns();
    GUID G{};
    G.Data1 = (uint32_t)(Seq ^ (Ts & 0xFFFFFFFFULL));
    G.Data2 = (uint16_t)((Seq >> 32) ^ 0x4B45u);
    G.Data3 = (uint16_t)(0x4000u | ((Ts >> 32) & 0x0FFFu)); // UUID version 4
    G.Data4[0] = (uint8_t)(0x80u | (Seq & 0x3Fu));          // RFC 4122 variant
    G.Data4[1] = (uint8_t)((Seq >> 8) & 0xFFu);
    G.Data4[2] = (uint8_t)((Seq >> 16) & 0xFFu);
    G.Data4[3] = (uint8_t)((Seq >> 24) & 0xFFu);
    G.Data4[4] = (uint8_t)((Ts >> 8) & 0xFFu);
    G.Data4[5] = (uint8_t)((Ts >> 16) & 0xFFu);
    G.Data4[6] = (uint8_t)((Ts >> 24) & 0xFFu);
    G.Data4[7] = (uint8_t)((Ts >> 40) & 0xFFu);
    return G;
}

bool MatchesFilter(const EtwRegistration& Reg, uint8_t Level, uint64_t Keyword) {
    if (!Reg.Enabled) {
        return false;
    }
    if (Reg.Level != 0 && Level > Reg.Level) {
        return false;
    }
    if (Keyword != 0) {
        if ((Keyword & Reg.MatchAnyKeyword) == 0) {
            return false;
        }
        if ((Keyword & Reg.MatchAllKeyword) != Reg.MatchAllKeyword) {
            return false;
        }
    }
    return true;
}

bool ReadBoundedGuestWideString(uc_engine* Uc, uint64_t Va, size_t MaxChars, std::wstring& Out) {
    Out.clear();
    if (!Va) {
        return false;
    }
    for (size_t I = 0; I <= MaxChars; ++I) {
        if (I > (UINT64_MAX - Va) / sizeof(wchar_t)) {
            return false;
        }
        wchar_t Ch = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, Va + I * sizeof(wchar_t), &Ch, sizeof(Ch))) {
            return false;
        }
        if (Ch == 0) {
            return true;
        }
        if (I == MaxChars) {
            return false; // Exceeds MaxChars without terminator
        }
        Out.push_back(Ch);
    }
    return false;
}

NTSTATUS RegisterProviderCommon(
    LPCGUID ProviderId,
    PVOID EnableCallback,
    PVOID CallbackContext,
    uint64_t* RegHandle,
    bool IsClassic)
{
    if (!ProviderId || !RegHandle) {
        return STATUS_INVALID_PARAMETER;
    }
    uc_engine* Uc = CurrentUc();
    GUID Guid{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ProviderId, &Guid, sizeof(Guid))) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        Handle = gNextRegHandle++;
        EtwRegistration Reg{};
        Reg.ProviderId = Guid;
        Reg.EnableCallback = (uint64_t)EnableCallback;
        Reg.CallbackContext = (uint64_t)CallbackContext;
        Reg.Enabled = false;
        Reg.IsClassic = IsClassic;
        gRegistrations.emplace(Handle, std::move(Reg));
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)RegHandle, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        gRegistrations.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }

    Logger::Log("{GRY}\t%s: {%08lX-%04hX-%04hX} -> handle=0x%llx{RESET}\n",
        IsClassic ? "EtwRegisterClassicProvider" : "EtwRegister",
        Guid.Data1, Guid.Data2, Guid.Data3, (unsigned long long)Handle);
    return STATUS_SUCCESS;
}

NTSTATUS UnregisterProviderCommon(uint64_t RegHandle, const char* ApiName) {
    bool Removed = false;
    {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        Removed = (gRegistrations.erase(RegHandle) > 0);
    }
    if (!Removed) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    Logger::Log("{GRY}\t%s: handle=0x%llx{RESET}\n", ApiName, (unsigned long long)RegHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_EtwRegister(LPCGUID ProviderId, PVOID EnableCallback, PVOID CallbackContext, uint64_t* RegHandle) {
    return RegisterProviderCommon(ProviderId, EnableCallback, CallbackContext, RegHandle, false);
}

NTSTATUS h_EtwUnregister(uint64_t RegHandle) {
    return UnregisterProviderCommon(RegHandle, "EtwUnregister");
}

NTSTATUS h_EtwRegisterClassicProvider(
    LPCGUID ProviderGuid,
    uint32_t Type,
    PVOID EnableCallback,
    PVOID CallbackContext,
    uint64_t* RegHandle)
{
    (void)Type;
    return RegisterProviderCommon(ProviderGuid, EnableCallback, CallbackContext, RegHandle, true);
}

NTSTATUS h_EtwUnregisterClassicProvider(uint64_t RegHandle) {
    return UnregisterProviderCommon(RegHandle, "EtwUnregisterClassicProvider");
}

NTSTATUS h_EtwWriteEx(
    uint64_t RegHandle,
    const void* EventDescriptor,
    uint64_t Filter,
    uint32_t Flags,
    const GUID* ActivityId,
    const GUID* RelatedActivityId,
    uint32_t UserDataCount,
    const void* UserData)
{
    (void)Filter;
    (void)Flags;
    if (!EventDescriptor || UserDataCount > kMaxUserDataCount) {
        return STATUS_INVALID_PARAMETER;
    }
    if (UserDataCount > 0 && !UserData) {
        return STATUS_INVALID_PARAMETER;
    }

    uc_engine* Uc = CurrentUc();
    GuestEventDescriptor Desc{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)EventDescriptor, &Desc, sizeof(Desc))) {
        return STATUS_INVALID_PARAMETER;
    }

    if (ActivityId) {
        GUID Act{};
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ActivityId, &Act, sizeof(Act))) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if (RelatedActivityId) {
        GUID Rel{};
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)RelatedActivityId, &Rel, sizeof(Rel))) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    if (UserDataCount > 0) {
        std::vector<GuestEventDataDescriptor> DataDescs(UserDataCount);
        const size_t TotalDescBytes = (size_t)UserDataCount * sizeof(GuestEventDataDescriptor);
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)UserData, DataDescs.data(), TotalDescBytes)) {
            return STATUS_INVALID_PARAMETER;
        }
        for (const auto& D : DataDescs) {
            if (D.Size > 0) {
                if (!D.Ptr || (D.Ptr + D.Size) < D.Ptr) {
                    return STATUS_INVALID_PARAMETER;
                }
            }
        }
    }

    std::string ProviderName;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        auto It = gRegistrations.find(RegHandle);
        if (It != gRegistrations.end()) {
            Found = true;
            It->second.EventCount++;
            ProviderName = It->second.ProviderName;
        }
    }
    if (!Found) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    if (gWriteLogCount.fetch_add(1, std::memory_order_relaxed) < kMaxRateLimitedLogs) {
        Logger::Log("{GRY}\tEtwWriteEx: handle=0x%llx name='%s' id=%u lvl=%u kw=0x%llx count=%u{RESET}\n",
            (unsigned long long)RegHandle, ProviderName.c_str(),
            (unsigned)Desc.Id, (unsigned)Desc.Level, (unsigned long long)Desc.Keyword, UserDataCount);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_EtwWriteTransfer(
    uint64_t RegHandle,
    const void* EventDescriptor,
    const GUID* ActivityId,
    const GUID* RelatedActivityId,
    uint32_t UserDataCount,
    const void* UserData)
{
    return h_EtwWriteEx(RegHandle, EventDescriptor, 0, 0, ActivityId, RelatedActivityId, UserDataCount, UserData);
}

NTSTATUS h_EtwWrite(
    uint64_t RegHandle,
    const void* EventDescriptor,
    const GUID* ActivityId,
    uint32_t UserDataCount,
    const void* UserData)
{
    return h_EtwWriteEx(RegHandle, EventDescriptor, 0, 0, ActivityId, nullptr, UserDataCount, UserData);
}

NTSTATUS h_EtwWriteString(uint64_t RegHandle, uint8_t Level, uint64_t Keyword, const wchar_t* String) {
    if (!String) {
        return STATUS_INVALID_PARAMETER;
    }
    uc_engine* Uc = CurrentUc();
    std::wstring Text;
    if (!ReadBoundedGuestWideString(Uc, (uint64_t)String, kMaxEtwStringChars, Text)) {
        return STATUS_INVALID_PARAMETER;
    }

    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        auto It = gRegistrations.find(RegHandle);
        if (It != gRegistrations.end()) {
            Found = true;
            It->second.EventCount++;
        }
    }
    if (!Found) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    if (gWriteLogCount.fetch_add(1, std::memory_order_relaxed) < kMaxRateLimitedLogs) {
        Logger::Log("{GRY}\tEtwWriteString: handle=0x%llx lvl=%u kw=0x%llx len=%zu{RESET}\n",
            (unsigned long long)RegHandle, (unsigned)Level, (unsigned long long)Keyword, Text.size());
    }
    return STATUS_SUCCESS;
}

BOOLEAN h_EtwEventEnabled(uint64_t RegHandle, const void* EventDescriptor) {
    if (!EventDescriptor) {
        return FALSE;
    }
    GuestEventDescriptor Desc{};
    if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)EventDescriptor, &Desc, sizeof(Desc))) {
        return FALSE;
    }
    std::lock_guard<std::mutex> Guard(gEtwMu);
    auto It = gRegistrations.find(RegHandle);
    if (It == gRegistrations.end()) {
        return FALSE;
    }
    return MatchesFilter(It->second, Desc.Level, Desc.Keyword) ? TRUE : FALSE;
}

BOOLEAN h_EtwProviderEnabled(uint64_t RegHandle, uint8_t Level, uint64_t Keyword) {
    std::lock_guard<std::mutex> Guard(gEtwMu);
    auto It = gRegistrations.find(RegHandle);
    if (It == gRegistrations.end()) {
        return FALSE;
    }
    return MatchesFilter(It->second, Level, Keyword) ? TRUE : FALSE;
}

NTSTATUS h_EtwSetInformation(
    uint64_t RegHandle,
    uint32_t InformationClass,
    const void* EventInformation,
    uint32_t InformationLength)
{
    if (InformationLength > kMaxEtwInfoBytes) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InformationLength > 0 && !EventInformation) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InformationClass > kMaxKnownInfoClass) {
        return STATUS_INVALID_PARAMETER;
    }

    std::vector<uint8_t> InfoBytes;
    if (InformationLength > 0) {
        InfoBytes.resize(InformationLength);
        if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)EventInformation, InfoBytes.data(), InformationLength)) {
            return STATUS_INVALID_PARAMETER;
        }
    }

    std::string ParsedName;
    bool IsTraits = (InformationClass == kEventProviderSetTraits);
    if (IsTraits) {
        ParsedName = ParseTraceLoggingProviderName(InfoBytes);
    }

    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gEtwMu);
        auto It = gRegistrations.find(RegHandle);
        if (It != gRegistrations.end()) {
            Found = true;
            if (IsTraits) {
                It->second.Traits = std::move(InfoBytes);
                It->second.ProviderName = ParsedName;
            }
        }
    }
    if (!Found) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    if (IsTraits) {
        Logger::Log("{GRY}\tEtwSetInformation(Traits): handle=0x%llx name='%s' len=%u{RESET}\n",
            (unsigned long long)RegHandle, ParsedName.c_str(), InformationLength);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_EtwActivityIdControl(uint32_t ControlCode, GUID* ActivityId) {
    if (!ActivityId) {
        return STATUS_INVALID_PARAMETER;
    }
    uc_engine* Uc = CurrentUc();
    GUID Incoming{};
    GUID Outgoing{};

    switch (ControlCode) {
    case kActivityCtrlGetId:
        Outgoing = gThreadActivityId;
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ActivityId, &Outgoing, sizeof(Outgoing))) {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    case kActivityCtrlSetId:
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ActivityId, &Incoming, sizeof(Incoming))) {
            return STATUS_INVALID_PARAMETER;
        }
        gThreadActivityId = Incoming;
        return STATUS_SUCCESS;
    case kActivityCtrlCreateId:
        Outgoing = GenerateActivityGuid();
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ActivityId, &Outgoing, sizeof(Outgoing))) {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    case kActivityCtrlGetSetId:
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ActivityId, &Incoming, sizeof(Incoming))) {
            return STATUS_INVALID_PARAMETER;
        }
        Outgoing = gThreadActivityId;
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ActivityId, &Outgoing, sizeof(Outgoing))) {
            return STATUS_INVALID_PARAMETER;
        }
        gThreadActivityId = Incoming;
        return STATUS_SUCCESS;
    case kActivityCtrlCreateSetId:
        Outgoing = gThreadActivityId;
        Incoming = GenerateActivityGuid();
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ActivityId, &Outgoing, sizeof(Outgoing))) {
            return STATUS_INVALID_PARAMETER;
        }
        gThreadActivityId = Incoming;
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

NTSTATUS h_NtTraceControl(
    ULONG FunctionCode,
    PVOID InBuffer,
    ULONG InBufferLen,
    PVOID OutBuffer,
    ULONG OutBufferLen,
    PULONG ReturnLength) {
    (void)InBuffer;
    (void)InBufferLen;
    uc_engine* Uc = CurrentUc();
    auto* HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    if (HostRetLen) {
        *HostRetLen = 0;
    }
    if (OutBuffer && OutBufferLen > 0 && Uc) {
        if (auto* HostOut = (uint8_t*)UcPtr((uint8_t*)OutBuffer)) {
            memset(HostOut, 0, OutBufferLen);
        }
    }
    Logger::Log("{GRY}\tNtTraceControl: func=%u inLen=%u outLen=%u{RESET}\n",
        FunctionCode, InBufferLen, OutBufferLen);
    return STATUS_SUCCESS;
}

NTSTATUS h_EtwEnableTrace(
    ULONG Enable,
    ULONG EnableFlag,
    ULONG EnableLevel,
    PVOID ControlGuid,
    uint64_t TraceHandle) {
    (void)Enable; (void)EnableFlag; (void)EnableLevel; (void)ControlGuid; (void)TraceHandle;
    return STATUS_SUCCESS;
}

} // namespace

namespace EtwTrace {

void RegisterEtwTraceExports() {
    Provider::AddFuncImpl("EtwRegister", h_EtwRegister);
    Provider::AddFuncImpl("EtwUnregister", h_EtwUnregister);
    Provider::AddFuncImpl("EtwWrite", h_EtwWrite);
    Provider::AddFuncImpl("EtwWriteTransfer", h_EtwWriteTransfer);
    Provider::AddFuncImpl("EtwWriteEx", h_EtwWriteEx);
    Provider::AddFuncImpl("EtwWriteString", h_EtwWriteString);
    Provider::AddFuncImpl("EtwEventEnabled", h_EtwEventEnabled);
    Provider::AddFuncImpl("EtwProviderEnabled", h_EtwProviderEnabled);
    Provider::AddFuncImpl("EtwSetInformation", h_EtwSetInformation);
    Provider::AddFuncImpl("EtwActivityIdControl", h_EtwActivityIdControl);
    Provider::AddFuncImpl("EtwRegisterClassicProvider", h_EtwRegisterClassicProvider);
    Provider::AddFuncImpl("EtwUnregisterClassicProvider", h_EtwUnregisterClassicProvider);
    Provider::AddFuncImpl("EtwEnableTrace", h_EtwEnableTrace);
    Provider::AddFuncImpl("NtTraceControl", h_NtTraceControl);
    Provider::AddFuncImpl("ZwTraceControl", h_NtTraceControl);
}

void ResetAll() {
    std::lock_guard<std::mutex> Guard(gEtwMu);
    gRegistrations.clear();
    gNextRegHandle = 0xE7000001ULL;
    gWriteLogCount.store(0, std::memory_order_relaxed);
    gActivityCounter.store(1, std::memory_order_relaxed);
    gThreadActivityId = {};
}

} // namespace EtwTrace
