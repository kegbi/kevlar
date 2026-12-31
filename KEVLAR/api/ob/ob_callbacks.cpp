#include "include/common.h"
#include "ob_object.h"
#include "api/nt/nt_memory.h"
#include "api/ps/ps_process.h"
#include "host/config/kevlar_telemetry.h"
#include <cstdio>
#include <ostream>
#include <unordered_map>
#include <vector>

namespace {

struct HandleAccessEntry {
    ACCESS_MASK GrantedAccess = 0;
    ULONG Attributes = 0;
};

std::mutex gHandleAccessLock;
std::unordered_map<uintptr_t, HandleAccessEntry> gHandleAccessMap;

struct ObRegisteredOperation {
    uint64_t ObjectTypePtrUc = 0;
    uint32_t Operations = 0;
    uint64_t PreOperationUc = 0;
    uint64_t PostOperationUc = 0;
};

struct ObRegisteredCallbackSet {
    uint64_t Handle = 0;
    uint16_t Version = 0;
    uint64_t RegistrationContext = 0;
    std::wstring Altitude;
    std::vector<ObRegisteredOperation> Ops;
};

std::mutex gObCallbackLock;
std::vector<uint64_t> gObCallbackOrder;
std::unordered_map<uint64_t, ObRegisteredCallbackSet> gObCallbackSets;
uint64_t gNextObRegHandle = 0x0BC0000100000001ULL;
thread_local bool gInObCallback = false;

std::string EncodeWideHexLocal(const std::wstring& W) {
    if (W.empty()) return "-";
    static const char kHex[] = "0123456789abcdef";
    std::string Out;
    Out.reserve(W.size() * 4);
    for (wchar_t Ch : W) {
        uint16_t V = (uint16_t)Ch;
        Out.push_back(kHex[(V >> 12) & 0xFu]);
        Out.push_back(kHex[(V >> 8) & 0xFu]);
        Out.push_back(kHex[(V >> 4) & 0xFu]);
        Out.push_back(kHex[V & 0xFu]);
    }
    return Out;
}

std::wstring DecodeWideHexLocal(const std::string& H) {
    if (H.empty() || H == "-") return {};
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return C - 'a' + 10;
        if (C >= 'A' && C <= 'F') return C - 'A' + 10;
        return -1;
    };
    std::wstring Out;
    Out.reserve(H.size() / 4);
    for (size_t I = 0; I + 3 < H.size(); I += 4) {
        int N0 = Nib(H[I]), N1 = Nib(H[I + 1]), N2 = Nib(H[I + 2]), N3 = Nib(H[I + 3]);
        if (N0 < 0 || N1 < 0 || N2 < 0 || N3 < 0) break;
        Out.push_back((wchar_t)((N0 << 12) | (N1 << 8) | (N2 << 4) | N3));
    }
    return Out;
}

} // namespace

bool DoesObOpMatchType(uint64_t OpTypePtrUc, uint64_t TargetTypeUc) {
    if (!TargetTypeUc) return false;
    if (!OpTypePtrUc) return true;
    if (OpTypePtrUc == TargetTypeUc) return true;
    if (const auto* L1 = (const uint64_t*)ProcessVmManager::ResolveVaToHostPtr(OpTypePtrUc)) {
        if (*L1 == TargetTypeUc) return true;
        if (*L1 != 0) {
            if (const auto* L2 = (const uint64_t*)ProcessVmManager::ResolveVaToHostPtr(*L1)) {
                if (*L2 == TargetTypeUc) return true;
            }
        }
    }
    return false;
}

namespace ObCallbackManager {

bool HasRegisteredCallbacks() {
    if (gInObCallback) return false;
    std::lock_guard<std::mutex> Guard(gObCallbackLock);
    return !gObCallbackSets.empty();
}

void RecordHandleGrantedAccess(HANDLE Handle, ACCESS_MASK GrantedAccess, ULONG HandleAttributes) {
    if (!Handle) return;
    std::lock_guard<std::mutex> G(gHandleAccessLock);
    gHandleAccessMap[(uintptr_t)Handle] = HandleAccessEntry{ GrantedAccess, HandleAttributes };
}

bool LookupHandleGrantedAccess(HANDLE Handle, ACCESS_MASK& OutGrantedAccess, ULONG& OutAttributes) {
    if (!Handle) return false;
    std::lock_guard<std::mutex> G(gHandleAccessLock);
    auto It = gHandleAccessMap.find((uintptr_t)Handle);
    if (It == gHandleAccessMap.end()) return false;
    OutGrantedAccess = It->second.GrantedAccess;
    OutAttributes = It->second.Attributes;
    return true;
}

void EraseHandleGrantedAccess(HANDLE Handle) {
    if (!Handle) return;
    std::lock_guard<std::mutex> G(gHandleAccessLock);
    gHandleAccessMap.erase((uintptr_t)Handle);
}

ACCESS_MASK DispatchHandleCallbacks(
    uint32_t Operation,
    bool IsKernelHandle,
    uint64_t ObjectUc,
    uint64_t ObjectTypeUc,
    ACCESS_MASK OriginalDesiredAccess,
    uint64_t SourceProcUc,
    uint64_t TargetProcUc,
    NTSTATUS ReturnStatus)
{
    ACCESS_MASK CurAccess = OriginalDesiredAccess;
    if (!ObjectUc || !ObjectTypeUc || gInObCallback)
        return CurAccess;

    struct ActiveOpItem {
        uint64_t RegCtx = 0;
        uint64_t PreUc = 0;
        uint64_t PostUc = 0;
        uint64_t CallContext = 0;
    };
    std::vector<ActiveOpItem> Matched;
    {
        std::lock_guard<std::mutex> Guard(gObCallbackLock);
        for (uint64_t Cookie : gObCallbackOrder) {
            auto SIt = gObCallbackSets.find(Cookie);
            if (SIt == gObCallbackSets.end()) continue;
            const auto& Set = SIt->second;
            for (const auto& Op : Set.Ops) {
                if ((Op.Operations & Operation) != 0 && DoesObOpMatchType(Op.ObjectTypePtrUc, ObjectTypeUc)) {
                    Matched.push_back(ActiveOpItem{ Set.RegistrationContext, Op.PreOperationUc, Op.PostOperationUc, 0 });
                }
            }
        }
    }
    if (Matched.empty())
        return CurAccess;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return CurAccess;

    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, 0x100u, 'bCbO');
    auto* BufHost = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !BufHost) {
        if (BufUc) UnicornMem::FreePool(Uc, BufUc);
        return CurAccess;
    }

    struct ScopedObGuard {
        ScopedObGuard() { gInObCallback = true; }
        ~ScopedObGuard() { gInObCallback = false; }
    } ObGuard;

    uint8_t CurIrql = UnicornEmu::GetEngineIrql(Uc);
    const uint32_t InfoFlags = IsKernelHandle ? 1u : 0u;
    const uint64_t PreInfoUc = BufUc;
    const uint64_t PreParamsUc = BufUc + 0x40u;
    const uint64_t PostInfoUc = BufUc + 0x80u;
    const uint64_t PostParamsUc = BufUc + 0xC0u;

    for (auto& Item : Matched) {
        if (!Item.PreUc) continue;
        memset(BufHost, 0, 0x80u);
        WriteLe<uint32_t>(BufHost + 0x00, static_cast<uint32_t>(Operation));
        WriteLe<uint32_t>(BufHost + 0x04, static_cast<uint32_t>(InfoFlags));
        WriteLe<uint64_t>(BufHost + 0x08, static_cast<uint64_t>(ObjectUc));
        WriteLe<uint64_t>(BufHost + 0x10, static_cast<uint64_t>(ObjectTypeUc));
        WriteLe<uint64_t>(BufHost + 0x18, static_cast<uint64_t>(0ULL));
        WriteLe<uint64_t>(BufHost + 0x20, static_cast<uint64_t>(PreParamsUc));

        *(ACCESS_MASK*)(BufHost + 0x40) = CurAccess;
        *(ACCESS_MASK*)(BufHost + 0x44) = OriginalDesiredAccess;
        if (Operation == 2u) {
            WriteLe<uint64_t>(BufHost + 0x48, static_cast<uint64_t>(SourceProcUc));
            WriteLe<uint64_t>(BufHost + 0x50, static_cast<uint64_t>(TargetProcUc));
        }

        uint64_t RetRax = 0;
        if (UnicornEmu::InvokeGuestFunction(Item.PreUc, Item.RegCtx, PreInfoUc, 0, 0, 2, &RetRax, CurIrql)) {
            CurAccess = *(const ACCESS_MASK*)(BufHost + 0x40);
            Item.CallContext = ReadLe<uint64_t>(BufHost + 0x18);
        }
    }

    for (auto It = Matched.rbegin(); It != Matched.rend(); ++It) {
        if (!It->PostUc) continue;
        memset(BufHost + 0x80u, 0, 0x80u);
        WriteLe<uint32_t>(BufHost + 0x80 + 0x00, static_cast<uint32_t>(Operation));
        WriteLe<uint32_t>(BufHost + 0x80 + 0x04, static_cast<uint32_t>(InfoFlags));
        WriteLe<uint64_t>(BufHost + 0x80 + 0x08, static_cast<uint64_t>(ObjectUc));
        WriteLe<uint64_t>(BufHost + 0x80 + 0x10, static_cast<uint64_t>(ObjectTypeUc));
        WriteLe<uint64_t>(BufHost + 0x80 + 0x18, static_cast<uint64_t>(It->CallContext));
        WriteLe<int32_t>(BufHost + 0x80 + 0x20, static_cast<int32_t>((int32_t)ReturnStatus));
        WriteLe<uint64_t>(BufHost + 0x80 + 0x28, static_cast<uint64_t>(PostParamsUc));
        *(ACCESS_MASK*)(BufHost + 0xC0) = (ReturnStatus >= 0) ? CurAccess : 0u;

        uint64_t DummyRax = 0;
        UnicornEmu::InvokeGuestFunction(It->PostUc, It->RegCtx, PostInfoUc, 0, 0, 2, &DummyRax, CurIrql);
    }

    UnicornMem::FreePool(Uc, BufUc);
    return CurAccess;
}

void ExportSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gObCallbackLock);
    char Buf[256] = {};
    for (uint64_t Cookie : gObCallbackOrder) {
        auto SIt = gObCallbackSets.find(Cookie);
        if (SIt == gObCallbackSets.end()) continue;
        const auto& Set = SIt->second;
        std::string HexAlt = EncodeWideHexLocal(Set.Altitude);
        snprintf(Buf, sizeof(Buf), "ob_set\t0x%llx\t0x%x\t0x%llx\t",
            (unsigned long long)Set.Handle, (unsigned)Set.Version, (unsigned long long)Set.RegistrationContext);
        Out << Buf << HexAlt << "\n";
        for (const auto& Op : Set.Ops) {
            snprintf(Buf, sizeof(Buf), "ob_op\t0x%llx\t0x%llx\t0x%x\t0x%llx\t0x%llx\n",
                (unsigned long long)Set.Handle,
                (unsigned long long)Op.ObjectTypePtrUc,
                (unsigned)Op.Operations,
                (unsigned long long)Op.PreOperationUc,
                (unsigned long long)Op.PostOperationUc);
            Out << Buf;
        }
    }
}

void ImportSetSnapshotRow(uint64_t Handle, uint16_t Version, uint64_t RegContext, const std::string& HexAltitude) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Guard(gObCallbackLock);
    ObRegisteredCallbackSet Set{};
    Set.Handle = Handle;
    Set.Version = Version;
    Set.RegistrationContext = RegContext;
    Set.Altitude = DecodeWideHexLocal(HexAltitude);
    if (!gObCallbackSets.contains(Handle)) {
        gObCallbackOrder.push_back(Handle);
    }
    gObCallbackSets[Handle] = std::move(Set);
    if (Handle >= gNextObRegHandle) {
        gNextObRegHandle = Handle + 1ULL;
    }
    KevlarTelemetry::RecordObCallback(Handle);
}

void ImportOpSnapshotRow(uint64_t Handle, uint64_t ObjectTypePtrUc, uint32_t Operations, uint64_t PreUc, uint64_t PostUc) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Guard(gObCallbackLock);
    auto It = gObCallbackSets.find(Handle);
    if (It == gObCallbackSets.end()) return;
    It->second.Ops.push_back(ObRegisteredOperation{ ObjectTypePtrUc, Operations, PreUc, PostUc });
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gObCallbackLock);
        gObCallbackOrder.clear();
        gObCallbackSets.clear();
        gNextObRegHandle = 0x0BC0000100000001ULL;
    }
    {
        std::lock_guard<std::mutex> G(gHandleAccessLock);
        gHandleAccessMap.clear();
    }
}

} // namespace ObCallbackManager

NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle) {
    uint64_t CallerRva = KevlarCurrentCallerRva();
    auto HostRegHandle = RegistrationHandle ? UcPtr(RegistrationHandle) : nullptr;
    if (!CallbackRegistration || !HostRegHandle)
        return STATUS_INVALID_PARAMETER;

    auto RegBytes = (const uint8_t*)UcPtr(CallbackRegistration);
    if (!RegBytes)
        return STATUS_INVALID_PARAMETER;

    uint16_t Ver = ReadLe<uint16_t>(RegBytes + 0x00);
    uint16_t OpCount = ReadLe<uint16_t>(RegBytes + 0x02);
    USHORT AltLen = ReadLe<USHORT>(RegBytes + 0x08);
    uint64_t AltBufUc = ReadLe<uint64_t>(RegBytes + 0x10);
    uint64_t RegCtx = ReadLe<uint64_t>(RegBytes + 0x18);
    uint64_t OpArr = ReadLe<uint64_t>(RegBytes + 0x20);

    if (OpCount == 0 || OpCount > 64 || OpArr == 0) {
        *HostRegHandle = nullptr;
        return STATUS_INVALID_PARAMETER;
    }
    auto OpBytes = (const uint8_t*)UcPtr((void*)OpArr);
    if (!OpBytes) {
        *HostRegHandle = nullptr;
        return STATUS_INVALID_PARAMETER;
    }

    std::wstring Altitude;
    if (AltBufUc && AltLen >= sizeof(wchar_t)) {
        if (auto* HostAlt = UcPtr((const wchar_t*)AltBufUc)) {
            Altitude.assign(HostAlt, AltLen / sizeof(wchar_t));
        }
    }

    ObRegisteredCallbackSet Set = {};
    Set.Version = Ver;
    Set.RegistrationContext = RegCtx;
    Set.Altitude = Altitude;
    Set.Ops.reserve(OpCount);

    for (uint16_t I = 0; I < OpCount; ++I) {
        const uint8_t* Entry = OpBytes + (size_t)I * 0x20u;
        ObRegisteredOperation Op = {};
        Op.ObjectTypePtrUc = ReadLe<uint64_t>(Entry + 0x00);
        Op.Operations = ReadLe<uint32_t>(Entry + 0x08);
        Op.PreOperationUc = ReadLe<uint64_t>(Entry + 0x10);
        Op.PostOperationUc = ReadLe<uint64_t>(Entry + 0x18);
        if (Op.PreOperationUc == 0 && Op.PostOperationUc == 0) {
            *HostRegHandle = nullptr;
            return STATUS_INVALID_PARAMETER;
        }
        Set.Ops.push_back(Op);
        if (Op.PreOperationUc) KevlarTelemetry::RecordCallback("ObPreOperation", Op.PreOperationUc, CallerRva, "OB_OPERATION_REGISTRATION");
        if (Op.PostOperationUc) KevlarTelemetry::RecordCallback("ObPostOperation", Op.PostOperationUc, CallerRva, "OB_OPERATION_REGISTRATION");
    }

    uint64_t RegCookie = 0;
    {
        std::lock_guard<std::mutex> Guard(gObCallbackLock);
        if (!Altitude.empty()) {
            for (const auto& Kv : gObCallbackSets) {
                if (!Kv.second.Altitude.empty() && _wcsicmp(Kv.second.Altitude.c_str(), Altitude.c_str()) == 0) {
                    *HostRegHandle = nullptr;
                    return (NTSTATUS)0xC01C0015L; // STATUS_FLT_INSTANCE_ALTITUDE_COLLISION
                }
            }
        }
        RegCookie = gNextObRegHandle++;
        Set.Handle = RegCookie;
        gObCallbackOrder.push_back(RegCookie);
        gObCallbackSets[RegCookie] = std::move(Set);
    }

    *HostRegHandle = (PVOID)RegCookie;
    KevlarTelemetry::RecordObCallback(RegCookie);
    char Buf[128] = {};
    sprintf_s(Buf, "ver=0x%x op_count=%u op_arr=0x%llx handle=0x%llx", Ver, OpCount, OpArr, RegCookie);
    Logger::Log("{GRN}\tObRegisterCallbacks: %s caller=drv+0x%llx{RESET}\n", Buf, CallerRva);
    KevlarTelemetry::RecordCallback("ObRegisterCallbacks", (uint64_t)CallbackRegistration, CallerRva, Buf);
    return STATUS_SUCCESS;
}

void h_ObUnRegisterCallbacks(PVOID RegistrationHandle) {
    if (!RegistrationHandle)
        return;
    uint64_t Key = (uint64_t)(uintptr_t)RegistrationHandle;
    size_t Erased = 0;
    {
        std::lock_guard<std::mutex> Guard(gObCallbackLock);
        Erased = gObCallbackSets.erase(Key);
        if (Erased) {
            gObCallbackOrder.erase(
                std::remove(gObCallbackOrder.begin(), gObCallbackOrder.end(), Key),
                gObCallbackOrder.end());
        }
    }
    Logger::Log("{CYN}\tObUnRegisterCallbacks: handle=0x%llx (%s){RESET}\n",
        Key, Erased ? "unregistered" : "not found");
}

USHORT h_ObGetFilterVersion() {
    return 0x0100; // OB_FLT_REGISTRATION_VERSION
}
