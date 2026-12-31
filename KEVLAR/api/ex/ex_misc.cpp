#include "include/common.h"
#include "ex_misc.h"
#include "api/rtl/crt_string.h"
#include "core/exec/timing_spoof.h"
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <mutex>
#include <objbase.h>
#include <ostream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

static uc_engine* GetActiveEngineForExMisc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

namespace {
struct KevlarCallbackRegistration {
    LIST_ENTRY ListEntry;
    uint64_t CallbackObjectUc;
    uint64_t CallbackFunctionUc;
    uint64_t CallbackContextUc;
};

std::mutex gCallbackLock;
std::unordered_map<std::wstring, uint64_t> gNamedCallbacks;
std::unordered_map<uint64_t, std::vector<uint64_t>> gObjectRegistrations;

// Leaf mutex: never held across pool allocation/free or guest memory I/O.
std::mutex gExtShimMu;
std::unordered_set<uint64_t> gRegisteredExtensions;
std::unordered_set<uint64_t> gRegisteredShims;

std::wstring NormalizeCallbackName(const wchar_t* Raw, size_t CharLen) {
    std::wstring Out;
    Out.reserve(CharLen);
    for (size_t I = 0; I < CharLen && Raw[I] != L'\0'; ++I) {
        Out.push_back((wchar_t)std::towlower(Raw[I]));
    }
    return Out;
}

bool IsPrecreatedSystemCallback(const std::wstring& LowerName) {
    static const std::wstring kInitCompleteCb = std::wstring(L"\\callback\\pha") + L"se1initcomplete";
    return LowerName == L"\\callback\\powerstate" ||
           LowerName == L"\\callback\\setsystemtime" ||
           LowerName == L"\\callback\\setsystemstate" ||
           LowerName == L"\\callback\\processoradd" ||
           LowerName == L"\\callback\\licensingdata" ||
           LowerName == kInitCompleteCb ||
           LowerName == L"\\callback\\wdebnotificationcallback" ||
           LowerName == L"\\callback\\softrestart" ||
           LowerName == L"\\callback\\bootdriver" ||
           LowerName == L"\\callback\\enlightenmentstate" ||
           LowerName == L"\\callback\\ioexternaldmaunblock" ||
           LowerName == L"\\callback\\iosessionnotifications" ||
           LowerName == L"\\callback\\seimageverificationblockinfo" ||
           LowerName == L"\\callback\\seimageverificationdriverinfo" ||
           LowerName == L"\\callback\\542875f90f9b47f497b64ba219cacf69";
}
} // namespace

NTSTATUS h_ExCreateCallback(void* CallbackObject, void* ObjectAttributes, bool Create, bool AllowMultipleCallbacks) {
    auto HostCo = CallbackObject ? UcPtr((_CALLBACK_OBJECT**)CallbackObject) : nullptr;
    if (!HostCo)
        return STATUS_INVALID_PARAMETER;
    auto HostOa = ObjectAttributes ? UcPtr((OBJECT_ATTRIBUTES*)ObjectAttributes) : nullptr;
    auto HostObjName = (HostOa && HostOa->ObjectName) ? UcPtr(HostOa->ObjectName) : nullptr;
    auto HostBuf = (HostObjName && HostObjName->Buffer) ? UcPtr(HostObjName->Buffer) : nullptr;
    std::wstring LowerName;
    if (HostBuf && HostObjName->Length > 0) {
        LowerName = NormalizeCallbackName(HostBuf, HostObjName->Length / sizeof(wchar_t));
    }
    Logger::Log("{CYN}\tExCreateCallback: name=%ls create=%d multi=%d{RESET}\n",
        HostBuf ? HostBuf : L"(unnamed)", Create ? 1 : 0, AllowMultipleCallbacks ? 1 : 0);

    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        if (!LowerName.empty()) {
            auto It = gNamedCallbacks.find(LowerName);
            if (It != gNamedCallbacks.end() && UnicornMem::UcToHost(It->second) != nullptr) {
                *HostCo = (_CALLBACK_OBJECT*)It->second;
                return STATUS_SUCCESS;
            }
            if (!Create && !IsPrecreatedSystemCallback(LowerName)) {
                *HostCo = nullptr;
                return (NTSTATUS)0xC0000034; // STATUS_OBJECT_NAME_NOT_FOUND
            }
            if (!Create && IsPrecreatedSystemCallback(LowerName)) {
                AllowMultipleCallbacks = true;
            }
        }
    }

    uc_engine* Uc = GetActiveEngineForExMisc();
    uint64_t CoUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(CALLBACK_OBJECT), 'bCxE');
    auto* CoHost = (CALLBACK_OBJECT*)UnicornMem::UcToHost(CoUc);
    if (!CoUc || !CoHost)
        return (NTSTATUS)0xC000009A;

    memset(CoHost, 0, sizeof(CALLBACK_OBJECT));
    CoHost->Signature = 'llaC';
    uint64_t ListHeadUc = CoUc + offsetof(CALLBACK_OBJECT, RegisteredCallbacks);
    CoHost->RegisteredCallbacks.Flink = (PLIST_ENTRY)ListHeadUc;
    CoHost->RegisteredCallbacks.Blink = (PLIST_ENTRY)ListHeadUc;
    CoHost->AllowMultipleCallbacks = AllowMultipleCallbacks ? TRUE : FALSE;

    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        if (!LowerName.empty()) {
            gNamedCallbacks[LowerName] = CoUc;
        }
    }
    *HostCo = (_CALLBACK_OBJECT*)CoUc;
    return STATUS_SUCCESS;
}

PVOID h_ExRegisterCallback(PVOID CallbackObject, PVOID CallbackFunction, PVOID CallbackContext) {
    if (!CallbackObject || !CallbackFunction)
        return nullptr;
    uint64_t CoUc = (uint64_t)CallbackObject;
    auto* CoHost = (CALLBACK_OBJECT*)UnicornMem::UcToHost(CoUc);
    if (!CoHost)
        return nullptr;

    std::lock_guard<std::mutex> G(gCallbackLock);
    auto& Vec = gObjectRegistrations[CoUc];
    if (!CoHost->AllowMultipleCallbacks && !Vec.empty()) {
        return nullptr;
    }

    uc_engine* Uc = GetActiveEngineForExMisc();
    uint64_t RegUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(KevlarCallbackRegistration), 'rCxE');
    auto* RegHost = (KevlarCallbackRegistration*)UnicornMem::UcToHost(RegUc);
    if (!RegUc || !RegHost)
        return nullptr;

    memset(RegHost, 0, sizeof(*RegHost));
    RegHost->CallbackObjectUc = CoUc;
    RegHost->CallbackFunctionUc = (uint64_t)CallbackFunction;
    RegHost->CallbackContextUc = (uint64_t)CallbackContext;

    uint64_t ListHeadUc = CoUc + offsetof(CALLBACK_OBJECT, RegisteredCallbacks);
    uint64_t TailUc = (uint64_t)CoHost->RegisteredCallbacks.Blink;
    RegHost->ListEntry.Flink = (PLIST_ENTRY)ListHeadUc;
    RegHost->ListEntry.Blink = (PLIST_ENTRY)(TailUc ? TailUc : ListHeadUc);
    if (TailUc && TailUc != ListHeadUc) {
        if (auto* TailHost = (LIST_ENTRY*)UnicornMem::UcToHost(TailUc)) {
            TailHost->Flink = (PLIST_ENTRY)RegUc;
        }
    } else {
        CoHost->RegisteredCallbacks.Flink = (PLIST_ENTRY)RegUc;
    }
    CoHost->RegisteredCallbacks.Blink = (PLIST_ENTRY)RegUc;

    Vec.push_back(RegUc);
    return (PVOID)RegUc;
}

void h_ExUnregisterCallback(PVOID CallbackRegistration) {
    if (!CallbackRegistration) return;
    uint64_t RegUc = (uint64_t)CallbackRegistration;
    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        if (auto* RegHost = (KevlarCallbackRegistration*)UnicornMem::UcToHost(RegUc)) {
            uint64_t CoUc = RegHost->CallbackObjectUc;
            auto It = gObjectRegistrations.find(CoUc);
            if (It != gObjectRegistrations.end()) {
                auto& Vec = It->second;
                Vec.erase(std::remove(Vec.begin(), Vec.end(), RegUc), Vec.end());
            }
            uint64_t FlinkUc = (uint64_t)RegHost->ListEntry.Flink;
            uint64_t BlinkUc = (uint64_t)RegHost->ListEntry.Blink;
            if (auto* FHost = (LIST_ENTRY*)UnicornMem::UcToHost(FlinkUc))
                FHost->Blink = (PLIST_ENTRY)BlinkUc;
            if (auto* BHost = (LIST_ENTRY*)UnicornMem::UcToHost(BlinkUc))
                BHost->Flink = (PLIST_ENTRY)FlinkUc;
        }
    }
    if (UnicornMem::IsTracked(RegUc)) {
        UnicornMem::FreePool(GetActiveEngineForExMisc(), RegUc);
    }
}

void h_ExNotifyCallback(PVOID CallbackObject, PVOID Argument1, PVOID Argument2) {
    Logger::Log("{GRY}\tExNotifyCallback: obj=%p arg1=%p arg2=%p{RESET}\n", CallbackObject, Argument1, Argument2);
    if (!CallbackObject)
        return;

    struct PendingCall {
        uint64_t FnUc;
        uint64_t CtxUc;
    };
    std::vector<PendingCall> ToInvoke;
    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        auto It = gObjectRegistrations.find((uint64_t)CallbackObject);
        if (It != gObjectRegistrations.end()) {
            for (uint64_t RegUc : It->second) {
                if (const auto* RegHost = (const KevlarCallbackRegistration*)UnicornMem::UcToHost(RegUc)) {
                    if (RegHost->CallbackFunctionUc != 0) {
                        ToInvoke.push_back({ RegHost->CallbackFunctionUc, RegHost->CallbackContextUc });
                    }
                }
            }
        }
    }

    for (const auto& Item : ToInvoke) {
        UnicornEmu::InvokeGuestFunction(
            Item.FnUc,
            Item.CtxUc,
            (uint64_t)Argument1,
            (uint64_t)Argument2,
            0,
            3);
    }
}

NTSTATUS h_ExUuidCreate(GUID* Uuid) {
    if (!Uuid)
        return STATUS_INVALID_PARAMETER;
    GUID Local = {};
    if (FAILED(CoCreateGuid(&Local)))
        return STATUS_UNSUCCESSFUL;
    if (auto* HostUuid = (GUID*)UnicornMem::UcToHost((uint64_t)Uuid)) {
        *HostUuid = Local;
    } else if (auto* Uc = GetActiveEngineForExMisc()) {
        uc_mem_write(Uc, (uint64_t)Uuid, &Local, sizeof(Local));
    }
    return STATUS_SUCCESS;
}

void h_ExRaiseStatus(NTSTATUS Status) {
    RaiseGuestExceptionFromHook((uint32_t)Status, 0);
}

void h_RtlRaiseException(PVOID ExceptionRecord) {
    uint32_t ExceptionCode = 0xC0000001u; // STATUS_UNSUCCESSFUL fallback
    uint64_t FaultAddr = 0;
    uint64_t AccessType = 0;
    if (ExceptionRecord) {
        if (const auto* HostRec = (const EXCEPTION_RECORD*)UcPtr((uint8_t*)ExceptionRecord)) {
            ExceptionCode = (uint32_t)HostRec->ExceptionCode;
            if (ExceptionCode == 0xC0000005u && HostRec->NumberParameters >= 2) {
                AccessType = (uint64_t)HostRec->ExceptionInformation[0];
                FaultAddr = (uint64_t)HostRec->ExceptionInformation[1];
            } else if (HostRec->ExceptionAddress) {
                FaultAddr = (uint64_t)HostRec->ExceptionAddress;
            }
        }
    }
    Logger::Log("{MAG}\tRtlRaiseException: rec=%p code=0x%08x fault=0x%llx{RESET}\n",
        ExceptionRecord, ExceptionCode, (unsigned long long)FaultAddr);
    RaiseGuestExceptionFromHook(ExceptionCode, FaultAddr, AccessType);
}

void h_ExRaiseAccessViolation() {
    RaiseGuestExceptionFromHook(0xC0000005u, 0);
}

void h_ExRaiseDatatypeMisalignment() {
    RaiseGuestExceptionFromHook(0x80000002u, 0);
}

void h_ExSystemTimeToLocalTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER LocalTime) {
    auto HostSys = SystemTime ? UcPtr(SystemTime) : nullptr;
    auto HostLocal = LocalTime ? UcPtr(LocalTime) : nullptr;
    if (!HostSys || !HostLocal) return;
    int64_t BiasIn100Ns = GetVirtualTimeZoneBias100Ns();
    HostLocal->QuadPart = HostSys->QuadPart - BiasIn100Ns;
}

void h_ExLocalTimeToSystemTime(PLARGE_INTEGER LocalTime, PLARGE_INTEGER SystemTime) {
    auto HostLocal = LocalTime ? UcPtr(LocalTime) : nullptr;
    auto HostSys = SystemTime ? UcPtr(SystemTime) : nullptr;
    if (!HostLocal || !HostSys) return;
    int64_t BiasIn100Ns = GetVirtualTimeZoneBias100Ns();
    HostSys->QuadPart = HostLocal->QuadPart + BiasIn100Ns;
}

NTSTATUS h_ExGetFirmwareEnvironmentVariable(
    PUNICODE_STRING VariableName,
    LPGUID          VendorGuid,
    PVOID           Value,
    PULONG          ValueLength,
    PULONG          Attributes
) {
    auto HostVarName = VariableName ? UcPtr(VariableName) : nullptr;
    auto HostValLen = ValueLength ? UcPtr(ValueLength) : nullptr;
    auto HostVal = Value ? UcPtr(Value) : nullptr;
    auto HostAttr = Attributes ? UcPtr(Attributes) : nullptr;
    if (!HostVarName || !HostValLen)
        return STATUS_INVALID_PARAMETER;

    GUID LocalGuid = {};
    (void)UcPtrSafe(VendorGuid, LocalGuid);

    std::wstring VarStr;
    if (HostVarName->Buffer && HostVarName->Length > 0) {
        if (auto* Buf = UcPtr(HostVarName->Buffer)) {
            VarStr.assign(Buf, HostVarName->Length / sizeof(wchar_t));
        }
    }
    Logger::Log("{CYN}\tExGetFirmwareEnvironmentVariable: %ls (reqLen=%u){RESET}\n",
        VarStr.empty() ? L"(empty)" : VarStr.c_str(), *HostValLen);

    auto WriteByteVar = [&](uint8_t ByteVal) -> NTSTATUS {
        ULONG InLen = *HostValLen;
        *HostValLen = 1;
        if (HostAttr) *HostAttr = 0x7;
        if (InLen < 1 || !HostVal)
            return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
        *(uint8_t*)HostVal = ByteVal;
        return STATUS_SUCCESS;
    };

    if (_wcsicmp(VarStr.c_str(), L"SecureBoot") == 0 || _wcsicmp(VarStr.c_str(), L"DeployedMode") == 0)
        return WriteByteVar(1);
    if (_wcsicmp(VarStr.c_str(), L"SetupMode") == 0 || _wcsicmp(VarStr.c_str(), L"AuditMode") == 0)
        return WriteByteVar(0);
    if (_wcsicmp(VarStr.c_str(), L"BootOrder") == 0) {
        ULONG InLen = *HostValLen;
        *HostValLen = 2;
        if (HostAttr) *HostAttr = 0x7;
        if (InLen < 2 || !HostVal)
            return (NTSTATUS)0xC0000023;
        *(uint16_t*)HostVal = 0;
        return STATUS_SUCCESS;
    }
    if (_wcsicmp(VarStr.c_str(), L"BootCurrent") == 0) {
        ULONG InLen = *HostValLen;
        *HostValLen = 2;
        if (HostAttr) *HostAttr = 0x6;
        if (InLen < 2 || !HostVal)
            return (NTSTATUS)0xC0000023;
        *(uint16_t*)HostVal = 0;
        return STATUS_SUCCESS;
    }
    if (_wcsicmp(VarStr.c_str(), L"Boot0000") == 0) {
        static const wchar_t kDesc[] = L"Windows Boot Manager";
        static const wchar_t kFile[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
        const uint16_t DescBytes = (uint16_t)(sizeof(kDesc));
        const uint16_t FileBytes = (uint16_t)(sizeof(kFile));
        const uint16_t FileNodeLen = (uint16_t)(4u + FileBytes);
        const uint16_t EndNodeLen = 4u;
        const uint16_t PathListLen = (uint16_t)(FileNodeLen + EndNodeLen);
        const ULONG Total = (ULONG)(4u + 2u + DescBytes + PathListLen);
        ULONG InLen = *HostValLen;
        *HostValLen = Total;
        if (HostAttr) *HostAttr = 0x7;
        if (InLen < Total || !HostVal)
            return (NTSTATUS)0xC0000023;
        uint8_t* Out = (uint8_t*)HostVal;
        memset(Out, 0, Total);
        WriteLe<uint32_t>(Out + 0, static_cast<uint32_t>(0x00000001u)); // LOAD_OPTION_ACTIVE
        WriteLe<uint16_t>(Out + 4, static_cast<uint16_t>(PathListLen));
        memcpy(Out + 6, kDesc, DescBytes);
        uint8_t* Node = Out + 6 + DescBytes;
        Node[0] = 4u; // MEDIA_DEVICE_PATH
        Node[1] = 4u; // MEDIA_FILEPATH_DP
        WriteLe<uint16_t>(Node + 2, static_cast<uint16_t>(FileNodeLen));
        memcpy(Node + 4, kFile, FileBytes);
        uint8_t* End = Node + FileNodeLen;
        End[0] = 0x7Fu; // END_DEVICE_PATH_TYPE
        End[1] = 0xFFu; // END_ENTIRE_DEVICE_PATH_SUBTYPE
        WriteLe<uint16_t>(End + 2, static_cast<uint16_t>(EndNodeLen));
        return STATUS_SUCCESS;
    }

    *HostValLen = 0;
    return (NTSTATUS)0xC0000100; // STATUS_VARIABLE_NOT_FOUND
}

ULONG h_ExGetFirmwareType() {
    return 2;
}

void ExCallbackExportSnapshot(std::ostream& Out) {
    static const char kHex[] = "0123456789abcdef";
    std::lock_guard<std::mutex> G(gCallbackLock);
    char Buf[160] = {};
    for (const auto& [LowerName, CoUc] : gNamedCallbacks) {
        std::string HexName;
        if (LowerName.empty()) {
            HexName = "-";
        } else {
            HexName.reserve(LowerName.size() * 4);
            for (wchar_t Ch : LowerName) {
                uint16_t V = (uint16_t)Ch;
                HexName.push_back(kHex[(V >> 12) & 0xFu]);
                HexName.push_back(kHex[(V >> 8) & 0xFu]);
                HexName.push_back(kHex[(V >> 4) & 0xFu]);
                HexName.push_back(kHex[V & 0xFu]);
            }
        }
        snprintf(Buf, sizeof(Buf), "ex_named\t0x%llx\t", (unsigned long long)CoUc);
        Out << Buf << HexName << "\n";
    }
    for (const auto& [CoUc, RegVec] : gObjectRegistrations) {
        for (uint64_t RegUc : RegVec) {
            snprintf(Buf, sizeof(Buf), "ex_reg\t0x%llx\t0x%llx\n",
                (unsigned long long)CoUc, (unsigned long long)RegUc);
            Out << Buf;
        }
    }
}

void ExCallbackImportNamedRow(uint64_t CallbackObjectUc, const std::string& HexLowerName) {
    if (!CallbackObjectUc || HexLowerName.empty() || HexLowerName == "-") return;
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return C - 'a' + 10;
        if (C >= 'A' && C <= 'F') return C - 'A' + 10;
        return -1;
    };
    std::wstring LowerName;
    LowerName.reserve(HexLowerName.size() / 4);
    for (size_t I = 0; I + 3 < HexLowerName.size(); I += 4) {
        int N0 = Nib(HexLowerName[I]), N1 = Nib(HexLowerName[I + 1]), N2 = Nib(HexLowerName[I + 2]), N3 = Nib(HexLowerName[I + 3]);
        if (N0 < 0 || N1 < 0 || N2 < 0 || N3 < 0) break;
        LowerName.push_back((wchar_t)((N0 << 12) | (N1 << 8) | (N2 << 4) | N3));
    }
    if (LowerName.empty()) return;
    std::lock_guard<std::mutex> G(gCallbackLock);
    gNamedCallbacks[LowerName] = CallbackObjectUc;
}

void ExCallbackImportRegistrationRow(uint64_t CallbackObjectUc, uint64_t RegistrationUc) {
    if (!CallbackObjectUc || !RegistrationUc) return;
    std::lock_guard<std::mutex> G(gCallbackLock);
    auto& Vec = gObjectRegistrations[CallbackObjectUc];
    if (std::find(Vec.begin(), Vec.end(), RegistrationUc) == Vec.end()) {
        Vec.push_back(RegistrationUc);
    }
}

void ExCallbackResetSnapshotState() {
    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        gNamedCallbacks.clear();
        gObjectRegistrations.clear();
    }
    std::lock_guard<std::mutex> E(gExtShimMu);
    gRegisteredExtensions.clear();
    gRegisteredShims.clear();
}

NTSTATUS h_ExRegisterExtension(uint64_t OutExtensionPtrUc, uint32_t RegistrationVersion, uint64_t RegistrationInfoUc) {
    if (!OutExtensionPtrUc || !RegistrationInfoUc)
        return STATUS_INVALID_PARAMETER;
    if (RegistrationVersion == 0 || (RegistrationVersion & 0xFFFFu) < 1u)
        return (NTSTATUS)0xC0000059L; // STATUS_REVISION_MISMATCH
    uc_engine* Uc = GetActiveEngineForExMisc();
    if (!Uc)
        return (NTSTATUS)0xC0000001L;
    uint64_t ExtUc = UnicornMem::AllocatePoolWithTag(Uc, 0x40u, 'txeE');
    if (!ExtUc)
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES
    if (void* HostExt = UnicornMem::UcToHost(ExtUc))
        memset(HostExt, 0, 0x40u);
    if (!UnicornMem::WriteGuestBytes(Uc, OutExtensionPtrUc, &ExtUc, sizeof(ExtUc))) {
        UnicornMem::FreePool(Uc, ExtUc);
        return STATUS_INVALID_PARAMETER;
    }
    std::lock_guard<std::mutex> G(gExtShimMu);
    gRegisteredExtensions.insert(ExtUc);
    return STATUS_SUCCESS;
}

void h_ExUnregisterExtension(uint64_t ExtensionUc) {
    if (!ExtensionUc) return;
    bool Removed = false;
    {
        std::lock_guard<std::mutex> G(gExtShimMu);
        Removed = (gRegisteredExtensions.erase(ExtensionUc) > 0);
    }
    if (Removed) {
        uc_engine* Uc = GetActiveEngineForExMisc();
        if (Uc) UnicornMem::FreePool(Uc, ExtensionUc);
    }
}

NTSTATUS h_KseRegisterShim(uint64_t ShimUc, uint64_t DriverObjectUc, uint64_t ContextUc) {
    (void)DriverObjectUc;
    (void)ContextUc;
    if (!ShimUc)
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gExtShimMu);
    gRegisteredShims.insert(ShimUc);
    return STATUS_SUCCESS;
}

uint32_t ExFireNamedSystemCallback(const std::wstring& Name, PVOID Argument1, PVOID Argument2) {
    if (Name.empty())
        return 0;
    std::wstring Lower = NormalizeCallbackName(Name.c_str(), Name.size());
    uint64_t CoUc = 0;
    uint32_t RegCount = 0;
    {
        std::lock_guard<std::mutex> G(gCallbackLock);
        auto It = gNamedCallbacks.find(Lower);
        if (It == gNamedCallbacks.end() || !It->second)
            return 0;
        CoUc = It->second;
        auto RegIt = gObjectRegistrations.find(CoUc);
        if (RegIt != gObjectRegistrations.end()) {
            RegCount = (uint32_t)RegIt->second.size();
        }
    }
    if (RegCount == 0)
        return 0;
    Logger::Log("{CYN}\tExFireNamedSystemCallback: %ls (obj=0x%llx count=%u arg1=%p arg2=%p){RESET}\n",
        Lower.c_str(), CoUc, RegCount, Argument1, Argument2);
    h_ExNotifyCallback((PVOID)CoUc, Argument1, Argument2);
    return RegCount;
}

PVOID h_FirstEntrySList(PVOID ListHead) {
    if (!ListHead) return nullptr;
    const auto* HostHead = (const uint8_t*)UcPtr((uint8_t*)ListHead);
    if (!HostHead) return nullptr;
    const uint64_t Region = ReadLe<uint64_t>(HostHead + 8);
    return (PVOID)(Region & ~0xFULL);
}

void h_ExCleanupRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    (void)RunRefCacheAware;
}
