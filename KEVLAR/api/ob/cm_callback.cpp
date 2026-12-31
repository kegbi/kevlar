#include "include/unaligned_io.h"
#include "cm_callback.h"
#include "api/ps/ps_process.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "host/config/kevlar_telemetry.h"
#include "host/providers/provider.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <ostream>
#include <shared_mutex>
#include <vector>

namespace {

struct CmRegisteredEntry {
    int64_t Cookie = 0;
    uint64_t FunctionUc = 0;
    uint64_t ContextUc = 0;
    std::wstring Altitude;
    double AltitudeValue = 0.0;
    uint64_t Order = 0;
};

std::mutex gCmCallbackMu;
std::vector<CmRegisteredEntry> gCmCallbacks;
std::atomic<uint32_t> gCmActiveCount{ 0 };
int64_t gNextCmCookie = 0x00C4000100000001LL;
uint64_t gNextCmOrder = 1ULL;
thread_local bool gInCmCallback = false;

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

double ParseNumericAltitude(const std::wstring& Alt) {
    if (Alt.empty()) return 0.0;
    std::string Ascii;
    Ascii.reserve(Alt.size());
    for (wchar_t Ch : Alt) {
        if ((Ch >= L'0' && Ch <= L'9') || Ch == L'.' || Ch == L'-') Ascii.push_back((char)Ch);
        else break;
    }
    if (Ascii.empty()) return 0.0;
    return std::strtod(Ascii.c_str(), nullptr);
}

void SortCallbacksDescendingLocked() {
    std::stable_sort(gCmCallbacks.begin(), gCmCallbacks.end(), [](const CmRegisteredEntry& A, const CmRegisteredEntry& B) {
        if (A.AltitudeValue != B.AltitudeValue) return A.AltitudeValue > B.AltitudeValue;
        return A.Order < B.Order;
    });
}

NTSTATUS RegisterCmCallbackCommon(
    const char* ApiName, PVOID Function, PUNICODE_STRING Altitude, PVOID Context, PLARGE_INTEGER Cookie)
{
    uint64_t CallerRva = KevlarCurrentCallerRva();
    auto* HostCookie = Cookie ? UcPtr(Cookie) : nullptr;
    if (!Function || !HostCookie) return STATUS_INVALID_PARAMETER;

    std::wstring AltStr;
    if (Altitude) {
        if (auto* HostAlt = UcPtr(Altitude)) {
            if (HostAlt->Buffer && HostAlt->Length >= sizeof(wchar_t)) {
                if (auto* HostAltBuf = UcPtr(HostAlt->Buffer)) {
                    AltStr.assign(HostAltBuf, HostAlt->Length / sizeof(wchar_t));
                }
            }
        }
    }

    int64_t AssignedCookie = 0;
    {
        std::lock_guard<std::mutex> Guard(gCmCallbackMu);
        if (!AltStr.empty()) {
            for (const auto& Existing : gCmCallbacks) {
                if (!Existing.Altitude.empty() && _wcsicmp(Existing.Altitude.c_str(), AltStr.c_str()) == 0) {
                    HostCookie->QuadPart = 0;
                    return (NTSTATUS)0xC01C0011L; // STATUS_FLT_INSTANCE_ALTITUDE_COLLISION
                }
            }
        }
        AssignedCookie = gNextCmCookie++;
        gCmCallbacks.push_back(CmRegisteredEntry{
            AssignedCookie, (uint64_t)Function, (uint64_t)Context, AltStr, ParseNumericAltitude(AltStr), gNextCmOrder++
        });
        SortCallbacksDescendingLocked();
        gCmActiveCount.store((uint32_t)gCmCallbacks.size(), std::memory_order_release);
    }

    HostCookie->QuadPart = AssignedCookie;
    Logger::Log("{GRN}\t%s registered fn=0x%llx ctx=0x%llx alt=%ls cookie=0x%llx caller=drv+0x%llx{RESET}\n",
        ApiName, (uint64_t)Function, (uint64_t)Context, AltStr.c_str(), (uint64_t)AssignedCookie, CallerRva);
    KevlarTelemetry::RecordCallback(ApiName, (uint64_t)Function, CallerRva, "");
    return STATUS_SUCCESS;
}

std::vector<CmRegisteredEntry> SnapshotCmCallbacks() {
    std::lock_guard<std::mutex> Guard(gCmCallbackMu);
    return gCmCallbacks;
}

CmCallbackManager::CmPreResult DispatchPreInternal(
    uint32_t PreNotifyClass, uint32_t PostNotifyClass, uint64_t PreInfoUc, uint64_t KeyObjUc,
    size_t CallCtxOff, size_t ObjCtxOff)
{
    CmCallbackManager::CmPreResult Res;
    Res.PostNotifyClass = PostNotifyClass;
    Res.PreInfoUc = PreInfoUc;
    Res.KeyObjUc = KeyObjUc;

    auto List = SnapshotCmCallbacks();
    if (List.empty()) {
        SafeFreePool(CurrentUc(), PreInfoUc);
        Res.PreInfoUc = 0;
        return Res;
    }

    struct ScopedGuard {
        ScopedGuard() { gInCmCallback = true; }
        ~ScopedGuard() { gInCmCallback = false; }
    } Scope;

    auto* PreHost = PreInfoUc ? (uint8_t*)UnicornMem::UcToHost(PreInfoUc) : nullptr;
    uint8_t CurIrql = UnicornEmu::GetEngineIrql(UnicornThread::GetCurrentEngine());

    for (const auto& Cb : List) {
        if (PreHost) {
            if (CallCtxOff != SIZE_MAX) WriteLe<uint64_t>(PreHost + CallCtxOff, static_cast<uint64_t>(0));
            if (ObjCtxOff != SIZE_MAX) {
                WriteLe<uint64_t>(PreHost + ObjCtxOff, static_cast<uint64_t>(CmKeyObjects::GetObjectContext(KeyObjUc, Cb.Cookie)));
            }
        }
        uint64_t RetRax = 0;
        bool Ran = UnicornEmu::InvokeGuestFunction(
            Cb.FunctionUc, Cb.ContextUc, (uint64_t)PreNotifyClass, PreInfoUc, 0, 3, &RetRax, CurIrql);
        if (!Ran) continue;

        uint64_t SavedCallCtx = (PreHost && CallCtxOff != SIZE_MAX) ? ReadLe<uint64_t>(PreHost + CallCtxOff) : 0ULL;
        NTSTATUS St = (NTSTATUS)(uint32_t)RetRax;
        if (St == CmCallbackManager::kStatusCallbackBypass) {
            Res.Kind = CmCallbackManager::CmPreKind::Bypass;
            Res.Status = STATUS_SUCCESS;
            SafeFreePool(CurrentUc(), PreInfoUc);
            Res.PreInfoUc = 0;
            return Res;
        }
        if (St < 0) {
            Logger::Log("{YEL}\tCmCallback(0x%llx) blocked notify=%u with status=0x%08x{RESET}\n",
                Cb.FunctionUc, PreNotifyClass, (uint32_t)St);
            Res.Kind = CmCallbackManager::CmPreKind::Error;
            Res.Status = St;
            SafeFreePool(CurrentUc(), PreInfoUc);
            Res.PreInfoUc = 0;
            return Res;
        }
        Res.Invoked.push_back(CmCallbackManager::CmInvokedSlot{ Cb.Cookie, Cb.FunctionUc, Cb.ContextUc, SavedCallCtx });
    }
    return Res;
}

NTSTATUS DispatchPostInternal(CmCallbackManager::CmPreResult& Pre, uint64_t KeyObjOverride, NTSTATUS OpStatus) {
    NTSTATUS FinalStatus = OpStatus;
    uint64_t KeyObjUc = KeyObjOverride ? KeyObjOverride : Pre.KeyObjUc;
    auto* Uc = CurrentUc();

    if (!Pre.Invoked.empty() && Uc) {
        uint64_t PostUc = UnicornMem::AllocatePoolWithTag(Uc, 0x38u, 'pCmK');
        auto* PostHost = PostUc ? (uint8_t*)UnicornMem::UcToHost(PostUc) : nullptr;
        if (PostHost) {
            struct ScopedGuard {
                ScopedGuard() { gInCmCallback = true; }
                ~ScopedGuard() { gInCmCallback = false; }
            } Scope;

            uint8_t CurIrql = UnicornEmu::GetEngineIrql(UnicornThread::GetCurrentEngine());
            // Post callbacks run in ascending altitude order (reverse of Pre order).
            for (auto It = Pre.Invoked.rbegin(); It != Pre.Invoked.rend(); ++It) {
                memset(PostHost, 0, 0x38u);
                WriteLe<uint64_t>(PostHost + 0x00, static_cast<uint64_t>(KeyObjUc));                          // Object
                WriteLe<int32_t>(PostHost + 0x08, static_cast<int32_t>(FinalStatus));                        // Status
                WriteLe<uint64_t>(PostHost + 0x10, static_cast<uint64_t>(Pre.PreInfoUc));                     // PreInformation
                WriteLe<int32_t>(PostHost + 0x18, static_cast<int32_t>(FinalStatus));                        // ReturnStatus
                WriteLe<uint64_t>(PostHost + 0x20, static_cast<uint64_t>(It->CallContextUc));                 // CallContext
                WriteLe<uint64_t>(PostHost + 0x28, static_cast<uint64_t>(CmKeyObjects::GetObjectContext(KeyObjUc, It->Cookie))); // ObjectContext

                uint64_t RetRax = 0;
                bool Ran = UnicornEmu::InvokeGuestFunction(
                    It->FunctionUc, It->ContextUc, (uint64_t)Pre.PostNotifyClass, PostUc, 0, 3, &RetRax, CurIrql);
                if (Ran && (NTSTATUS)(uint32_t)RetRax == CmCallbackManager::kStatusCallbackBypass) {
                    FinalStatus = ReadLe<int32_t>(PostHost + 0x18);
                }
            }
        }
        SafeFreePool(Uc, PostUc);
    }

    if (Pre.PreInfoUc) {
        SafeFreePool(Uc, Pre.PreInfoUc);
        Pre.PreInfoUc = 0;
    }
    Pre.Invoked.clear();
    return FinalStatus;
}

uint64_t WriteEmbeddedUnicodeString(uint8_t* BaseHost, uint64_t BaseUc, size_t UsOff, size_t StrOff, const std::wstring& Text) {
    size_t StrBytes = Text.size() * sizeof(wchar_t);
    auto* UsHost = (UNICODE_STRING*)(BaseHost + UsOff);
    UsHost->Length = (USHORT)StrBytes;
    UsHost->MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    UsHost->Buffer = (PWSTR)(BaseUc + StrOff);
    if (StrBytes > 0) memcpy(BaseHost + StrOff, Text.data(), StrBytes);
    return BaseUc + UsOff;
}

} // namespace

namespace CmCallbackManager {

bool HasRegisteredCallbacks() {
    return !gInCmCallback && gCmActiveCount.load(std::memory_order_acquire) > 0;
}

void RegisterExports() {
    Provider::AddFuncImpl("CmCallbackGetKeyObjectID", (PVOID)h_CmCallbackGetKeyObjectID);
    Provider::AddFuncImpl("CmCallbackGetKeyObjectIDEx", (PVOID)h_CmCallbackGetKeyObjectIDEx);
    Provider::AddFuncImpl("CmCallbackReleaseKeyObjectIDEx", (PVOID)h_CmCallbackReleaseKeyObjectIDEx);
    Provider::AddFuncImpl("CmSetCallbackObjectContext", (PVOID)h_CmSetCallbackObjectContext);
    Provider::AddFuncImpl("CmGetCallbackVersion", (PVOID)h_CmGetCallbackVersion);
}

CmPreResult NotifyPreCreateOrOpenKeyEx(bool IsCreate, const wchar_t* CompleteName, ACCESS_MASK DesiredAccess) {
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};

    std::wstring NameStr = CompleteName ? std::wstring(CompleteName) : L"";
    size_t StrBytes = NameStr.size() * sizeof(wchar_t);
    // REG_CREATE_KEY_INFORMATION_V1 (0x88) + UNICODE_STRING (0x10) + string
    size_t Total = 0x98u + StrBytes + sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'bCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) {
        SafeFreePool(Uc, BufUc);
        return {};
    }
    memset(BufHost, 0, Total);
    uint64_t UsUc = WriteEmbeddedUnicodeString(BufHost, BufUc, 0x88u, 0x98u, NameStr);
    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(UsUc));
    *(ACCESS_MASK*)(BufHost + 0x38) = DesiredAccess;
    *(ACCESS_MASK*)(BufHost + 0x3C) = DesiredAccess;
    WriteLe<uint32_t>(BufHost + 0x68, static_cast<uint32_t>(1u)); // Version = 1

    // RegNtPreCreateKeyEx = 26 / Post = 27; RegNtPreOpenKeyEx = 28 / Post = 29
    uint32_t PreCls = IsCreate ? 26u : 28u;
    uint32_t PostCls = IsCreate ? 27u : 29u;
    return DispatchPreInternal(PreCls, PostCls, BufUc, 0, 0x50u, SIZE_MAX);
}

NTSTATUS NotifyPostCreateOrOpenKeyEx(CmPreResult& Pre, HANDLE KeyHandle, const std::wstring& NtPath, NTSTATUS OpStatus) {
    uint64_t KeyObjUc = (OpStatus >= 0 && KeyHandle) ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    return DispatchPostInternal(Pre, KeyObjUc, OpStatus);
}

CmPreResult NotifyPreSetValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName,
    ULONG TitleIndex, ULONG Type, const void* HostData, ULONG DataSize)
{
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};
    uint64_t KeyObjUc = KeyHandle ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    size_t StrBytes = ValueName.size() * sizeof(wchar_t);
    ULONG Clamped = (DataSize > 0x100000u) ? 0x100000u : DataSize;
    size_t DataOff = (0x50u + StrBytes + sizeof(wchar_t) + 7u) & ~size_t(7u);
    size_t Total = DataOff + (Clamped > 0 ? Clamped : 8u);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'vCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) { SafeFreePool(Uc, BufUc); return {}; }
    memset(BufHost, 0, Total);
    uint64_t UsUc = WriteEmbeddedUnicodeString(BufHost, BufUc, 0x40u, 0x50u, ValueName);
    uint64_t DataUc = (HostData && Clamped > 0) ? (BufUc + DataOff) : 0;
    if (HostData && Clamped > 0) memcpy(BufHost + DataOff, HostData, Clamped);

    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(KeyObjUc ? KeyObjUc : (uint64_t)(uintptr_t)KeyHandle));
    WriteLe<uint64_t>(BufHost + 0x08, static_cast<uint64_t>(UsUc));
    WriteLe<uint32_t>(BufHost + 0x10, static_cast<uint32_t>(TitleIndex));
    WriteLe<uint32_t>(BufHost + 0x14, static_cast<uint32_t>(Type));
    WriteLe<uint64_t>(BufHost + 0x18, static_cast<uint64_t>(DataUc));
    WriteLe<uint32_t>(BufHost + 0x20, static_cast<uint32_t>(Clamped));
    return DispatchPreInternal(1u, 16u, BufUc, KeyObjUc, 0x28u, 0x30u);
}

NTSTATUS NotifyPostSetValueKey(CmPreResult& Pre, NTSTATUS OpStatus) {
    return DispatchPostInternal(Pre, 0, OpStatus);
}

CmPreResult NotifyPreQueryValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName,
    ULONG InfoClass, uint64_t KeyValueInfoUc, ULONG Length, uint64_t ResultLengthUc)
{
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};
    uint64_t KeyObjUc = KeyHandle ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    size_t StrBytes = ValueName.size() * sizeof(wchar_t);
    size_t Total = 0x58u + StrBytes + sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'qCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) { SafeFreePool(Uc, BufUc); return {}; }
    memset(BufHost, 0, Total);
    uint64_t UsUc = WriteEmbeddedUnicodeString(BufHost, BufUc, 0x48u, 0x58u, ValueName);

    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(KeyObjUc ? KeyObjUc : (uint64_t)(uintptr_t)KeyHandle));
    WriteLe<uint64_t>(BufHost + 0x08, static_cast<uint64_t>(UsUc));
    WriteLe<uint32_t>(BufHost + 0x10, static_cast<uint32_t>(InfoClass));
    WriteLe<uint64_t>(BufHost + 0x18, static_cast<uint64_t>(KeyValueInfoUc));
    WriteLe<uint32_t>(BufHost + 0x20, static_cast<uint32_t>(Length));
    WriteLe<uint64_t>(BufHost + 0x28, static_cast<uint64_t>(ResultLengthUc));
    return DispatchPreInternal(8u, 23u, BufUc, KeyObjUc, 0x30u, 0x38u);
}

NTSTATUS NotifyPostQueryValueKey(CmPreResult& Pre, NTSTATUS OpStatus) {
    return DispatchPostInternal(Pre, 0, OpStatus);
}

CmPreResult NotifyPreDeleteValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName) {
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};
    uint64_t KeyObjUc = KeyHandle ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    size_t StrBytes = ValueName.size() * sizeof(wchar_t);
    size_t Total = 0x38u + StrBytes + sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'dCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) { SafeFreePool(Uc, BufUc); return {}; }
    memset(BufHost, 0, Total);
    uint64_t UsUc = WriteEmbeddedUnicodeString(BufHost, BufUc, 0x28u, 0x38u, ValueName);

    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(KeyObjUc ? KeyObjUc : (uint64_t)(uintptr_t)KeyHandle));
    WriteLe<uint64_t>(BufHost + 0x08, static_cast<uint64_t>(UsUc));
    return DispatchPreInternal(2u, 17u, BufUc, KeyObjUc, 0x10u, 0x18u);
}

NTSTATUS NotifyPostDeleteValueKey(CmPreResult& Pre, NTSTATUS OpStatus) {
    return DispatchPostInternal(Pre, 0, OpStatus);
}

CmPreResult NotifyPreDeleteKey(HANDLE KeyHandle, const std::wstring& NtPath) {
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};
    uint64_t KeyObjUc = KeyHandle ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, 0x20u, 'kCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) { SafeFreePool(Uc, BufUc); return {}; }
    memset(BufHost, 0, 0x20u);
    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(KeyObjUc ? KeyObjUc : (uint64_t)(uintptr_t)KeyHandle));
    return DispatchPreInternal(0u, 15u, BufUc, KeyObjUc, 0x08u, 0x10u);
}

NTSTATUS NotifyPostDeleteKey(CmPreResult& Pre, NTSTATUS OpStatus) {
    return DispatchPostInternal(Pre, 0, OpStatus);
}

CmPreResult NotifyPreKeyHandleClose(HANDLE KeyHandle, const std::wstring& NtPath) {
    if (!HasRegisteredCallbacks()) return {};
    auto* Uc = CurrentUc();
    if (!Uc) return {};
    uint64_t KeyObjUc = KeyHandle ? CmKeyObjects::GetOrCreateKeyObject(KeyHandle, NtPath) : 0;
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, 0x20u, 'hCmK');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufHost) { SafeFreePool(Uc, BufUc); return {}; }
    memset(BufHost, 0, 0x20u);
    WriteLe<uint64_t>(BufHost + 0x00, static_cast<uint64_t>(KeyObjUc ? KeyObjUc : (uint64_t)(uintptr_t)KeyHandle));
    return DispatchPreInternal(14u, 25u, BufUc, KeyObjUc, 0x08u, 0x10u);
}

NTSTATUS NotifyPostKeyHandleClose(CmPreResult& Pre, NTSTATUS OpStatus) {
    return DispatchPostInternal(Pre, 0, OpStatus);
}

void ExportSnapshot(std::ostream& Out) {
    static const char kHex[] = "0123456789abcdef";
    std::lock_guard<std::mutex> Guard(gCmCallbackMu);
    char Buf[192] = {};
    for (const auto& Cb : gCmCallbacks) {
        std::string HexAlt;
        if (Cb.Altitude.empty()) {
            HexAlt = "-";
        } else {
            HexAlt.reserve(Cb.Altitude.size() * 4);
            for (wchar_t Ch : Cb.Altitude) {
                uint16_t V = (uint16_t)Ch;
                HexAlt.push_back(kHex[(V >> 12) & 0xFu]);
                HexAlt.push_back(kHex[(V >> 8) & 0xFu]);
                HexAlt.push_back(kHex[(V >> 4) & 0xFu]);
                HexAlt.push_back(kHex[V & 0xFu]);
            }
        }
        snprintf(Buf, sizeof(Buf), "cm\t0x%llx\t0x%llx\t0x%llx\t",
            (unsigned long long)(uint64_t)Cb.Cookie,
            (unsigned long long)Cb.FunctionUc,
            (unsigned long long)Cb.ContextUc);
        Out << Buf << HexAlt << "\n";
    }
}

void ImportSnapshotRow(int64_t Cookie, uint64_t FunctionUc, uint64_t ContextUc, const std::string& HexAltitude) {
    if (Cookie == 0 || FunctionUc == 0) return;
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return C - 'a' + 10;
        if (C >= 'A' && C <= 'F') return C - 'A' + 10;
        return -1;
    };
    std::wstring Alt;
    if (!HexAltitude.empty() && HexAltitude != "-") {
        Alt.reserve(HexAltitude.size() / 4);
        for (size_t I = 0; I + 3 < HexAltitude.size(); I += 4) {
            int N0 = Nib(HexAltitude[I]), N1 = Nib(HexAltitude[I + 1]), N2 = Nib(HexAltitude[I + 2]), N3 = Nib(HexAltitude[I + 3]);
            if (N0 < 0 || N1 < 0 || N2 < 0 || N3 < 0) break;
            Alt.push_back((wchar_t)((N0 << 12) | (N1 << 8) | (N2 << 4) | N3));
        }
    }
    std::lock_guard<std::mutex> Guard(gCmCallbackMu);
    for (const auto& Ex : gCmCallbacks) {
        if (Ex.Cookie == Cookie) return;
    }
    gCmCallbacks.push_back(CmRegisteredEntry{ Cookie, FunctionUc, ContextUc, Alt, ParseNumericAltitude(Alt), gNextCmOrder++ });
    SortCallbacksDescendingLocked();
    if (Cookie >= gNextCmCookie) gNextCmCookie = Cookie + 1;
    gCmActiveCount.store((uint32_t)gCmCallbacks.size(), std::memory_order_release);
}

void ResetAll() {
    CmKeyObjects::ResetAll();
    std::lock_guard<std::mutex> Guard(gCmCallbackMu);
    gCmCallbacks.clear();
    gCmActiveCount.store(0, std::memory_order_release);
    gNextCmCookie = 0x00C4000100000001LL;
    gNextCmOrder = 1ULL;
}

} // namespace CmCallbackManager

NTSTATUS h_CmRegisterCallbackEx(PVOID Function, PUNICODE_STRING Altitude, PVOID Driver, PVOID Context, PLARGE_INTEGER Cookie, PVOID Reserved) {
    (void)Driver; (void)Reserved;
    return RegisterCmCallbackCommon("CmRegisterCallbackEx", Function, Altitude, Context, Cookie);
}

NTSTATUS h_CmUnRegisterCallback(LARGE_INTEGER Cookie) {
    if (Cookie.QuadPart == 0) return STATUS_INVALID_PARAMETER;
    bool Removed = false;
    {
        std::lock_guard<std::mutex> Guard(gCmCallbackMu);
        for (auto It = gCmCallbacks.begin(); It != gCmCallbacks.end(); ++It) {
            if (It->Cookie == Cookie.QuadPart) {
                Logger::Log("{CYN}\tCmUnRegisterCallback: unregistered cookie=0x%llx fn=0x%llx{RESET}\n",
                    (uint64_t)Cookie.QuadPart, It->FunctionUc);
                gCmCallbacks.erase(It);
                gCmActiveCount.store((uint32_t)gCmCallbacks.size(), std::memory_order_release);
                Removed = true;
                break;
            }
        }
    }
    if (!Removed) {
        Logger::Log("{YEL}\tCmUnRegisterCallback: unknown/already-removed cookie=0x%llx -> STATUS_INVALID_PARAMETER{RESET}\n",
            (uint64_t)Cookie.QuadPart);
        return STATUS_INVALID_PARAMETER;
    }
    // Purge per-cookie object contexts outside gCmCallbackMu.
    CmKeyObjects::PurgeCookieContexts(Cookie.QuadPart);
    return STATUS_SUCCESS;
}

NTSTATUS h_CmRegisterCallback(PVOID Function, PVOID Context, PLARGE_INTEGER Cookie) {
    return RegisterCmCallbackCommon("CmRegisterCallback", Function, nullptr, Context, Cookie);
}

NTSTATUS h_CmpRegisterCallbackInternal(PVOID Function, PVOID Context, PUNICODE_STRING Altitude,
    uint64_t Legacy, uint64_t AllowProtected, PLARGE_INTEGER Cookie) {
    (void)Legacy; (void)AllowProtected;
    return RegisterCmCallbackCommon("CmpRegisterCallbackInternal", Function, Altitude, Context, Cookie);
}

uint32_t h_MmVerifyCallbackFunctionCheckFlags(PVOID Routine, uint32_t Flags) {
    uint64_t CallerRva = KevlarCurrentCallerRva();
    Logger::Log("{GRN}\tMmVerifyCallbackFunctionCheckFlags routine=0x%llx flags=0x%x -> %u caller=drv+0x%llx{RESET}\n",
        (uint64_t)Routine, Flags, Routine ? 1u : 0u, CallerRva);
    return Routine ? 1u : 0u;
}

PVOID h_ExAllocateCallBack(PVOID Function, PVOID Context) {
    uint64_t CallerRva = KevlarCurrentCallerRva();
    uc_engine* Uc = CurrentUc();
    uint64_t BlockUc = UnicornMem::AllocatePool(Uc, 0x20);
    if (!BlockUc) return nullptr;
    if (auto* HostBlk = (uint64_t*)UnicornMem::UcToHost(BlockUc)) {
        HostBlk[0] = 0;
        HostBlk[1] = (uint64_t)Function;
        HostBlk[2] = (uint64_t)Context;
    }
    KevlarTelemetry::RecordCallback("ExAllocateCallBack", (uint64_t)Function, CallerRva, "");
    return (PVOID)BlockUc;
}

uint8_t h_ExCompareExchangeCallBack(PVOID FastRefSlot, PVOID NewBlock, PVOID OldBlock) {
    uint64_t SlotUc = (uint64_t)FastRefSlot;
    uint64_t NewVal = NewBlock ? (((uint64_t)NewBlock & ~0xFULL) | 0xFULL) : 0ULL;
    uint64_t ExpObj = (uint64_t)OldBlock & ~0xFULL;
    if (auto* HostSlot = (uint64_t*)UnicornMem::UcToHost(SlotUc)) {
        if (((*HostSlot) & ~0xFULL) != ExpObj) return 0;
        *HostSlot = NewVal;
        return 1;
    }
    uc_engine* Uc = CurrentUc();
    uint64_t CurRaw = 0;
    if (Uc && uc_mem_read(Uc, SlotUc, &CurRaw, 8) == UC_ERR_OK) {
        if ((CurRaw & ~0xFULL) != ExpObj) return 0;
        uc_mem_write(Uc, SlotUc, &NewVal, 8);
        return 1;
    }
    return 0;
}

uint64_t h_PsEtwTraceNotifyRoutine(PVOID Routine, uint32_t Index) {
    (void)Routine; (void)Index;
    return 0;
}

namespace {
struct SeImageVerifyEntry {
    uint64_t Handle = 0;
    uint32_t ImageType = 0;
    uint32_t CallbackType = 0;
    uint64_t CallbackRoutine = 0;
    uint64_t CallbackContext = 0;
};
std::mutex gSeImgVerifyMu;
std::vector<SeImageVerifyEntry> gSeImgVerifyCallbacks;
std::atomic<uint64_t> gSeImgVerifySeq{ 0 };
} // namespace

NTSTATUS h_SeRegisterImageVerificationCallback(uint32_t ImageType, uint32_t CallbackType, PVOID CallbackFunction, PVOID CallbackContext, PVOID Token, PVOID* CallbackHandle) {
    (void)Token;
    uint64_t CallerRva = KevlarCurrentCallerRva();
    const uint64_t AssignedHandle = 0x5E1A6ECB0001ULL + gSeImgVerifySeq.fetch_add(1, std::memory_order_relaxed);
    if (CallbackFunction) {
        std::lock_guard<std::mutex> G(gSeImgVerifyMu);
        gSeImgVerifyCallbacks.push_back({ AssignedHandle, ImageType, CallbackType, (uint64_t)CallbackFunction, (uint64_t)CallbackContext });
    }
    if (CallbackHandle) {
        if (auto* HostOut = (PVOID*)UcPtr(CallbackHandle)) *HostOut = (PVOID)AssignedHandle;
    }
    Logger::Log("{GRN}\tSeRegisterImageVerificationCallback img=%u type=%u fn=0x%llx ctx=0x%llx caller=drv+0x%llx -> 0x%llx{RESET}\n",
        ImageType, CallbackType, (uint64_t)CallbackFunction, (uint64_t)CallbackContext, CallerRva, (unsigned long long)AssignedHandle);
    KevlarTelemetry::RecordCallback("SeRegisterImageVerificationCallback", (uint64_t)CallbackFunction, CallerRva, "");
    return STATUS_SUCCESS;
}

void h_SeUnregisterImageVerificationCallback(PVOID CallbackHandle) {
    const uint64_t HandleVal = (uint64_t)CallbackHandle;
    {
        std::lock_guard<std::mutex> G(gSeImgVerifyMu);
        gSeImgVerifyCallbacks.erase(
            std::remove_if(gSeImgVerifyCallbacks.begin(), gSeImgVerifyCallbacks.end(),
                [HandleVal](const SeImageVerifyEntry& E) { return E.Handle == HandleVal; }),
            gSeImgVerifyCallbacks.end());
    }
    Logger::Log("{GRY}\tSeUnregisterImageVerificationCallback handle=0x%llx{RESET}\n", (unsigned long long)HandleVal);
}

namespace SeImageVerifyManager {

void ExportSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> G(gSeImgVerifyMu);
    char Buf[192] = {};
    for (const auto& E : gSeImgVerifyCallbacks) {
        sprintf_s(Buf, "se_image_verify\t0x%llx\t0x%x\t0x%x\t0x%llx\t0x%llx\n",
            (unsigned long long)E.Handle, E.ImageType, E.CallbackType,
            (unsigned long long)E.CallbackRoutine, (unsigned long long)E.CallbackContext);
        Out << Buf;
    }
}

void ImportSnapshotRow(uint64_t Handle, uint32_t ImageType, uint32_t CallbackType, uint64_t CallbackRoutine, uint64_t CallbackContext) {
    if (!CallbackRoutine) return;
    std::lock_guard<std::mutex> G(gSeImgVerifyMu);
    auto It = std::find_if(gSeImgVerifyCallbacks.begin(), gSeImgVerifyCallbacks.end(),
        [Handle](const SeImageVerifyEntry& E) { return E.Handle == Handle; });
    if (It == gSeImgVerifyCallbacks.end()) {
        gSeImgVerifyCallbacks.push_back({ Handle, ImageType, CallbackType, CallbackRoutine, CallbackContext });
    }
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gSeImgVerifyMu);
    gSeImgVerifyCallbacks.clear();
    gSeImgVerifySeq.store(0, std::memory_order_relaxed);
}

uint32_t DispatchCallbacks(uc_engine* Uc, uint32_t ImageType, uint32_t VerificationLevel, const std::wstring& ImagePath) {
    std::vector<SeImageVerifyEntry> Snap;
    {
        std::lock_guard<std::mutex> G(gSeImgVerifyMu);
        Snap = gSeImgVerifyCallbacks;
    }
    if (Snap.empty() || !Uc) return 0;

    uint64_t InfoUc = UnicornMem::AllocatePoolWithTag(Uc, 0x100u, 'vIeS');
    if (InfoUc) {
        if (auto* Host = (uint8_t*)UnicornMem::UcToHost(InfoUc)) {
            memset(Host, 0, 0x100u);
            WriteLe<uint32_t>(Host + 0x00, static_cast<uint32_t>(0x100u));
            WriteLe<uint32_t>(Host + 0x04, static_cast<uint32_t>(ImageType));
            WriteLe<uint32_t>(Host + 0x08, static_cast<uint32_t>(VerificationLevel));
            const size_t MaxChars = (0xC0u / sizeof(wchar_t)) - 1;
            const size_t CopyChars = (ImagePath.size() < MaxChars) ? ImagePath.size() : MaxChars;
            const uint16_t ByteLen = (uint16_t)(CopyChars * sizeof(wchar_t));
            WriteLe<uint16_t>(Host + 0x10, static_cast<uint16_t>(ByteLen));
            WriteLe<uint16_t>(Host + 0x12, static_cast<uint16_t>((uint16_t)(ByteLen + sizeof(wchar_t))));
            WriteLe<uint64_t>(Host + 0x18, static_cast<uint64_t>(InfoUc + 0x40ULL));
            if (CopyChars > 0) memcpy(Host + 0x40, ImagePath.c_str(), ByteLen);
        }
    }

    uint32_t Invoked = 0;
    for (const auto& Cb : Snap) {
        if (!Cb.CallbackRoutine) continue;
        if (ImageType != 0 && Cb.ImageType != 0 && Cb.ImageType != ImageType) continue;
        UnicornEmu::InvokeGuestFunction(
            Cb.CallbackRoutine, Cb.CallbackContext, Cb.CallbackType, InfoUc, 0, 3, nullptr, 0 /*PASSIVE_LEVEL*/);
        Invoked++;
    }
    if (InfoUc && UnicornMem::IsTracked(InfoUc)) UnicornMem::FreePool(Uc, InfoUc);
    return Invoked;
}

} // namespace SeImageVerifyManager
