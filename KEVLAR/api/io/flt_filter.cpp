#include "flt_internal.h"
#include "core/loader/os_layout.h"
#include "api/ke/ke_event.h"
#include "api/ob/ob_directory.h"
#include "host/config/kevlar_telemetry.h"
#include "host/providers/provider.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ostream>

namespace FltDetail {

std::mutex gFltStateMu;
std::unordered_map<uint64_t, FltFilterState> gFltFilters;
std::unordered_map<uint64_t, FltVolumeState> gFltVolumes;
std::unordered_map<uint64_t, FltInstanceState> gFltInstances;
std::unordered_map<uint64_t, uint64_t> gFltCbdToIopb;

namespace {

std::mutex gFltStubMu;
std::unordered_map<std::string, uint64_t> gFltStubSentinels;
thread_local bool gInFltUnload = false;
constexpr uint32_t kFltMaxArrayEntries = 128u;
constexpr uint32_t kFltFilterTag = 'tlFF';
constexpr uint32_t kFltVolumeTag = 'loVF';
constexpr uint32_t kFltInstanceTag = 'snIF';
constexpr uint32_t kFltCbdTag = 'dCbF';
constexpr uint32_t kFltIopbTag = 'bPoF';
constexpr uint32_t kFltRelObjTag = 'jbRF';
constexpr uint32_t kFltFileObjTag = 'bOlF';

void FillRelatedObjects(FltRelatedObjectsRaw* Out, uint64_t FilterUc, uint64_t VolUc, uint64_t InstUc, uint64_t FileObjUc) {
    memset(Out, 0, sizeof(*Out));
    Out->Size = (uint16_t)sizeof(FltRelatedObjectsRaw);
    Out->Filter = FilterUc;
    Out->Volume = VolUc;
    Out->Instance = InstUc;
    Out->FileObject = FileObjUc;
}

void WriteUcUnicodeString(uint8_t* BaseHost, uint64_t BaseUc, size_t& Cursor, UNICODE_STRING* OutUs, const std::wstring& Text, size_t MaxBytes) {
    if (!OutUs) return;
    size_t StrBytes = Text.size() * sizeof(wchar_t);
    if (Cursor + StrBytes + sizeof(wchar_t) > MaxBytes) {
        OutUs->Length = 0;
        OutUs->MaximumLength = 0;
        OutUs->Buffer = nullptr;
        return;
    }
    memcpy(BaseHost + Cursor, Text.data(), StrBytes);
    *(wchar_t*)(BaseHost + Cursor + StrBytes) = L'\0';
    OutUs->Length = (USHORT)StrBytes;
    OutUs->MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    OutUs->Buffer = (PWSTR)(BaseUc + Cursor);
    Cursor += StrBytes + sizeof(wchar_t);
}

void TeardownFilterInternal(uint64_t FilterUc) {
    struct InstTeardown {
        uint64_t InstanceUc = 0;
        uint64_t VolumeUc = 0;
        uint64_t StartCb = 0;
        uint64_t CompleteCb = 0;
    };
    std::vector<InstTeardown> Teardowns;
    std::vector<uint64_t> RemovedVolumes;
    bool RemovedFilter = false;

    CloseOwnedPortsForFilter(FilterUc);

    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltFilters.find(FilterUc);
        if (It == gFltFilters.end()) {
            return;
        }
        uint64_t StartCb = It->second.InstanceTeardownStartCallbackUc;
        uint64_t CompleteCb = It->second.InstanceTeardownCompleteCallbackUc;
        for (uint64_t InstUc : It->second.Instances) {
            auto Iit = gFltInstances.find(InstUc);
            if (Iit != gFltInstances.end()) {
                Teardowns.push_back(InstTeardown{ InstUc, Iit->second.VolumeUc, StartCb, CompleteCb });
                gFltInstances.erase(Iit);
            }
        }
        gFltFilters.erase(It);
        RemovedFilter = true;
    }

    auto* Uc = CurrentUc();
    for (const auto& Td : Teardowns) {
        if (Td.StartCb != 0 || Td.CompleteCb != 0) {
            uint64_t RelUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltRelatedObjectsRaw), kFltRelObjTag) : 0;
            auto* RelHost = RelUc ? (FltRelatedObjectsRaw*)UnicornMem::UcToHost(RelUc) : nullptr;
            if (RelHost) {
                FillRelatedObjects(RelHost, FilterUc, Td.VolumeUc, Td.InstanceUc, 0);
                uint64_t RetRax = 0;
                if (Td.StartCb != 0) {
                    UnicornEmu::InvokeGuestFunction(Td.StartCb, RelUc, kFltTeardownFilterUnload, 0, 0, 2, &RetRax, 0);
                    KevlarTelemetry::RecordCallback("FltInstanceTeardownStart", Td.StartCb, 0, "executed");
                }
                if (Td.CompleteCb != 0) {
                    UnicornEmu::InvokeGuestFunction(Td.CompleteCb, RelUc, kFltTeardownFilterUnload, 0, 0, 2, &RetRax, 0);
                    KevlarTelemetry::RecordCallback("FltInstanceTeardownComplete", Td.CompleteCb, 0, "executed");
                }
            }
            SafeFreePool(Uc, RelUc);
        }
        ReleaseContextsForTarget(Td.InstanceUc, kFltContextInstance);
        SafeFreePool(Uc, Td.InstanceUc);
    }

    ReleaseContextsForTarget(FilterUc, 0 /*all remaining contexts owned by this filter*/);
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        if (gFltFilters.empty() && gFltInstances.empty()) {
            for (const auto& [VolUc, _] : gFltVolumes) {
                RemovedVolumes.push_back(VolUc);
            }
            gFltVolumes.clear();
        }
    }
    for (uint64_t VolUc : RemovedVolumes) {
        ReleaseContextsForTarget(VolUc, kFltContextVolume);
        SafeFreePool(Uc, VolUc);
    }
    if (RemovedFilter) {
        SafeFreePool(Uc, FilterUc);
    }
}

uint64_t CreateSyntheticFileObject(uc_engine* Uc, const std::wstring& NtPath) {
    if (!Uc) return 0;
    size_t StrBytes = NtPath.size() * sizeof(wchar_t);
    size_t Total = sizeof(_FILE_OBJECT) + StrBytes + sizeof(wchar_t) + 0x10u;
    uint64_t FoUc = UnicornMem::AllocatePoolWithTag(Uc, Total, kFltFileObjTag);
    auto* FoHost = FoUc ? (_FILE_OBJECT*)UnicornMem::UcToHost(FoUc) : nullptr;
    if (!FoHost) {
        SafeFreePool(Uc, FoUc);
        return 0;
    }
    memset(FoHost, 0, Total);
    FoHost->Type = 5;
    FoHost->Size = sizeof(_FILE_OBJECT);
    uint64_t StrUc = FoUc + sizeof(_FILE_OBJECT);
    auto* StrHost = (uint8_t*)FoHost + sizeof(_FILE_OBJECT);
    if (StrBytes > 0) memcpy(StrHost, NtPath.data(), StrBytes);
    FoHost->FileName.Length = (USHORT)StrBytes;
    FoHost->FileName.MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    FoHost->FileName.Buffer = (PWSTR)StrUc;
    ObjectDirectoryManager::RegisterNamedObjectPath(FoUc, NtPath, L"");
    return FoUc;
}

} // namespace

void RegisterFltExport(const char* Name, PVOID Fn) {
    if (!Name || !Fn) return;
    Provider::AddFuncImpl(Name, Fn);
    std::string Prefixed = std::string("fltmgr.sys!") + Name;
    auto& Map = Provider::function_providers;
    std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
    Map[Prefixed] = Fn;
    Provider::hook_return_widths[Fn] = 8;
}

bool LookupFilterContextReg(uint64_t FilterUc, uint16_t ContextType, FltContextRegEntry& Out) {
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    auto It = gFltFilters.find(FilterUc);
    if (It == gFltFilters.end()) return false;
    for (const auto& Reg : It->second.ContextRegs) {
        if (Reg.ContextType == ContextType) {
            Out = Reg;
            return true;
        }
    }
    return false;
}

uint64_t EnsureDefaultVolumeLocked(uc_engine* Uc) {
    if (!gFltVolumes.empty()) {
        return gFltVolumes.begin()->first;
    }
    if (!Uc) return 0;
    gFltStateMu.unlock();
    uint64_t VolUc = UnicornMem::AllocatePoolWithTag(Uc, 0x100u, kFltVolumeTag);
    uint64_t DiskUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(_DEVICE_OBJECT), 'kDsF');
    gFltStateMu.lock();
    if (!gFltVolumes.empty()) {
        gFltStateMu.unlock();
        SafeFreePool(Uc, VolUc);
        SafeFreePool(Uc, DiskUc);
        gFltStateMu.lock();
        return gFltVolumes.begin()->first;
    }
    if (!VolUc) {
        gFltStateMu.unlock();
        SafeFreePool(Uc, DiskUc);
        gFltStateMu.lock();
        return 0;
    }
    if (auto* DiskHost = DiskUc ? (_DEVICE_OBJECT*)UnicornMem::UcToHost(DiskUc) : nullptr) {
        memset(DiskHost, 0, sizeof(_DEVICE_OBJECT));
        DiskHost->Type = 3;
        DiskHost->Size = sizeof(_DEVICE_OBJECT);
        DiskHost->DeviceType = 7u; // FILE_DEVICE_DISK
    }
    FltVolumeState Vol;
    Vol.VolumeUc = VolUc;
    Vol.DiskDeviceUc = DiskUc;
    Vol.DeviceType = kFileDeviceDiskFileSystem;
    Vol.FileSystemType = kFltFsTypeNtfs;
    Vol.RefCount = 1;
    gFltVolumes[VolUc] = Vol;
    return VolUc;
}

bool LookupInstanceFilterAndVolume(uint64_t InstanceUc, uint64_t& OutFilterUc, uint64_t& OutVolumeUc) {
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    auto It = gFltInstances.find(InstanceUc);
    if (It == gFltInstances.end()) return false;
    OutFilterUc = It->second.FilterUc;
    OutVolumeUc = It->second.VolumeUc;
    return true;
}

} // namespace FltDetail

using namespace FltDetail;

NTSTATUS h_FltRegisterFilter(PVOID Driver, PVOID Registration, PVOID* RetFilter) {
    auto* HostRetFilter = RetFilter ? UcPtr(RetFilter) : nullptr;
    if (!Registration || !HostRetFilter)
        return STATUS_INVALID_PARAMETER;
    auto* RegBytes = (const uint8_t*)UcPtr(Registration);
    if (!RegBytes)
        return STATUS_INVALID_PARAMETER;

    uint16_t Sz = *(const uint16_t*)(RegBytes + 0x00);
    uint16_t Ver = *(const uint16_t*)(RegBytes + 0x02);
    uint32_t RegFlags = (Sz >= 0x08) ? *(const uint32_t*)(RegBytes + 0x04) : 0u;
    uint64_t CtxRegPtr = (Sz >= 0x10) ? *(const uint64_t*)(RegBytes + 0x08) : 0ULL;
    uint64_t OpRegPtr = (Sz >= 0x18) ? *(const uint64_t*)(RegBytes + 0x10) : 0ULL;
    uint64_t UnloadCb = (Sz >= 0x20) ? *(const uint64_t*)(RegBytes + 0x18) : 0ULL;
    uint64_t SetupCb = (Sz >= 0x28) ? *(const uint64_t*)(RegBytes + 0x20) : 0ULL;
    uint64_t QueryTdCb = (Sz >= 0x30) ? *(const uint64_t*)(RegBytes + 0x28) : 0ULL;
    uint64_t TdStartCb = (Sz >= 0x38) ? *(const uint64_t*)(RegBytes + 0x30) : 0ULL;
    uint64_t TdCompleteCb = (Sz >= 0x40) ? *(const uint64_t*)(RegBytes + 0x38) : 0ULL;
    uint64_t GenNameCb = (Sz >= 0x48) ? *(const uint64_t*)(RegBytes + 0x40) : 0ULL;
    uint64_t NormNameCb = (Sz >= 0x50) ? *(const uint64_t*)(RegBytes + 0x48) : 0ULL;
    uint64_t NormCleanCb = (Sz >= 0x58) ? *(const uint64_t*)(RegBytes + 0x50) : 0ULL;

    auto* Uc = CurrentUc();
    uint64_t FakeFilter = Uc ? UnicornMem::AllocatePoolWithTag(Uc, 0x200u, kFltFilterTag) : 0;
    if (!FakeFilter)
        return kStatusInsufficientResources;

    FltFilterState State;
    State.FilterUc = FakeFilter;
    State.DriverObjectUc = (uint64_t)Driver;
    State.Flags = RegFlags;
    State.Version = Ver;
    State.UnloadCallbackUc = UnloadCb;
    State.InstanceSetupCallbackUc = SetupCb;
    State.InstanceQueryTeardownCallbackUc = QueryTdCb;
    State.InstanceTeardownStartCallbackUc = TdStartCb;
    State.InstanceTeardownCompleteCallbackUc = TdCompleteCb;
    State.GenerateFileNameCallbackUc = GenNameCb;
    State.NormalizeNameComponentCallbackUc = NormNameCb;
    State.NormalizeContextCleanupCallbackUc = NormCleanCb;

    if (CtxRegPtr != 0) {
        for (uint32_t I = 0; I < kFltMaxArrayEntries; ++I) {
            FltContextRegistrationRaw Raw{};
            if (!UnicornMem::ReadGuestBytes(Uc, CtxRegPtr + (uint64_t)I * sizeof(Raw), &Raw, sizeof(Raw)))
                break;
            if (Raw.ContextType == kFltContextEnd)
                break;
            State.ContextRegs.push_back(FltContextRegEntry{
                Raw.ContextType, Raw.Flags, Raw.ContextCleanupCallback, Raw.Size, Raw.PoolTag,
                Raw.ContextAllocateCallback, Raw.ContextFreeCallback
            });
        }
    }
    if (OpRegPtr != 0) {
        for (uint32_t I = 0; I < kFltMaxArrayEntries; ++I) {
            FltOperationRegistrationRaw Raw{};
            if (!UnicornMem::ReadGuestBytes(Uc, OpRegPtr + (uint64_t)I * sizeof(Raw), &Raw, sizeof(Raw)))
                break;
            if (Raw.MajorFunction == kIrpMjOperationEnd)
                break;
            State.OpRegs.push_back(FltOpRegEntry{
                Raw.MajorFunction, Raw.Flags, Raw.PreOperation, Raw.PostOperation
            });
        }
    }

    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        gFltFilters[FakeFilter] = std::move(State);
    }

    *HostRetFilter = (PVOID)FakeFilter;
    uint64_t CallerRva = KevlarCurrentCallerRva();
    KevlarTelemetry::RecordFltFilter(FakeFilter);
    char Detail[160] = {};
    sprintf_s(Detail, "sz=0x%x ver=0x%x flags=0x%x op_reg=0x%llx ctx_reg=0x%llx unload=0x%llx",
        Sz, Ver, RegFlags, OpRegPtr, CtxRegPtr, UnloadCb);
    Logger::Log("{GRN}FltRegisterFilter: %s filter=0x%llx caller=drv+0x%llx{RESET}\n", Detail, FakeFilter, CallerRva);
    KevlarTelemetry::RecordCallback("FltRegisterFilter", (uint64_t)Registration, CallerRva, Detail);
    if (UnloadCb != 0) {
        KevlarTelemetry::RecordCallback("FltFilterUnload", UnloadCb, CallerRva, "FLT_REGISTRATION.FilterUnloadCallback");
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_FltStartFiltering(PVOID Filter) {
    uint64_t FilterUc = (uint64_t)Filter;
    if (!FilterUc)
        return STATUS_INVALID_PARAMETER;

    uint64_t VolUc = 0;
    uint64_t SetupCb = 0;
    bool AlreadyStarted = false;
    auto* Uc = CurrentUc();
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltFilters.find(FilterUc);
        if (It == gFltFilters.end())
            return STATUS_INVALID_PARAMETER;
        if (It->second.FilteringStarted) {
            AlreadyStarted = true;
        } else {
            It->second.FilteringStarted = true;
            SetupCb = It->second.InstanceSetupCallbackUc;
            VolUc = EnsureDefaultVolumeLocked(Uc);
        }
    }
    if (AlreadyStarted) return STATUS_SUCCESS;
    if (!VolUc || !Uc) return kStatusInsufficientResources;

    uint64_t InstUc = UnicornMem::AllocatePoolWithTag(Uc, 0x100u, kFltInstanceTag);
    if (!InstUc) return kStatusInsufficientResources;
    bool Attach = true;
    if (SetupCb != 0) {
        uint64_t RelUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltRelatedObjectsRaw), kFltRelObjTag);
        if (auto* RelHost = RelUc ? (FltRelatedObjectsRaw*)UnicornMem::UcToHost(RelUc) : nullptr) {
            FillRelatedObjects(RelHost, FilterUc, VolUc, InstUc, 0);
            uint64_t RetRax = 0;
            bool Ok = UnicornEmu::InvokeGuestFunction(
                SetupCb, RelUc, kFltSetupAutoAttach, kFileDeviceDiskFileSystem, kFltFsTypeNtfs, 4, &RetRax, 0);
            KevlarTelemetry::RecordCallback("FltInstanceSetup", SetupCb, 0, "executed");
            if (Ok && (NTSTATUS)(uint32_t)RetRax == kStatusFltDoNotAttach) {
                Attach = false;
                Logger::Log("{YEL}FltStartFiltering: InstanceSetupCallback returned STATUS_FLT_DO_NOT_ATTACH{RESET}\n");
            }
        }
        SafeFreePool(Uc, RelUc);
    }

    if (!Attach) {
        SafeFreePool(Uc, InstUc);
        return STATUS_SUCCESS;
    }

    bool OrphanInst = false;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltFilters.find(FilterUc);
        if (It == gFltFilters.end()) {
            OrphanInst = true;
        } else {
            gFltInstances[InstUc] = FltInstanceState{ InstUc, FilterUc, VolUc, 1u, true };
            It->second.Instances.push_back(InstUc);
        }
    }
    if (OrphanInst) {
        SafeFreePool(Uc, InstUc);
        return STATUS_SUCCESS;
    }
    Logger::Log("{GRN}FltStartFiltering: filter=0x%llx vol=0x%llx inst=0x%llx{RESET}\n", FilterUc, VolUc, InstUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_FltUnregisterFilter(PVOID Filter) {
    uint64_t FilterUc = (uint64_t)Filter;
    Logger::Log("{CYN}FltUnregisterFilter called (filter=0x%llx){RESET}\n", FilterUc);
    if (!FilterUc)
        return STATUS_INVALID_PARAMETER;
    // Correct Windows semantics: FltUnregisterFilter must NOT invoke FilterUnloadCallback.
    TeardownFilterInternal(FilterUc);
    return STATUS_SUCCESS;
}

bool FltTriggerFilterUnload(ULONG Flags) {
    struct PendingUnload {
        uint64_t FilterUc = 0;
        uint64_t UnloadCb = 0;
    };
    std::vector<PendingUnload> Pending;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        for (auto& [FilterUc, St] : gFltFilters) {
            if (!St.UnloadInvoked && St.UnloadCallbackUc != 0) {
                St.UnloadInvoked = true;
                Pending.push_back(PendingUnload{ FilterUc, St.UnloadCallbackUc });
            }
        }
    }
    if (Pending.empty())
        return false;

    bool AnyRan = false;
    struct ScopedFltUnload {
        ScopedFltUnload() { gInFltUnload = true; }
        ~ScopedFltUnload() { gInFltUnload = false; }
    } UnloadScope;

    for (const auto& Ent : Pending) {
        uint64_t RetRax = 0;
        Logger::Log("{CYN}Executing FltFilterUnloadCallback at 0x%llx (flags=0x%x)...{RESET}\n", Ent.UnloadCb, Flags);
        bool Ran = UnicornEmu::InvokeGuestFunction(Ent.UnloadCb, (uint64_t)Flags, 0, 0, 0, 1, &RetRax, 0);
        if (Ran) {
            AnyRan = true;
            KevlarTelemetry::RecordCallback("FltFilterUnload", Ent.UnloadCb, 0, "executed");
        }
        NTSTATUS UnloadSt = (NTSTATUS)(uint32_t)RetRax;
        if (Flags == 0u && Ran && UnloadSt < 0) {
            // Non-mandatory unload refused: keep filter registered and allow future unload attempts.
            std::lock_guard<std::mutex> Guard(gFltStateMu);
            auto It = gFltFilters.find(Ent.FilterUc);
            if (It != gFltFilters.end()) {
                It->second.UnloadInvoked = false;
            }
            Logger::Log("{YEL}FltFilterUnloadCallback refused non-mandatory unload status=0x%08x{RESET}\n", (uint32_t)UnloadSt);
            continue;
        }
        TeardownFilterInternal(Ent.FilterUc);
    }
    return AnyRan;
}

NTSTATUS h_FltObjectReference(PVOID Object) {
    uint64_t ObjUc = (uint64_t)Object;
    if (!ObjUc) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    if (auto It = gFltFilters.find(ObjUc); It != gFltFilters.end()) {
        It->second.RefCount++;
        return STATUS_SUCCESS;
    }
    if (auto It = gFltVolumes.find(ObjUc); It != gFltVolumes.end()) {
        It->second.RefCount++;
        return STATUS_SUCCESS;
    }
    if (auto It = gFltInstances.find(ObjUc); It != gFltInstances.end()) {
        It->second.RefCount++;
        return STATUS_SUCCESS;
    }
    return STATUS_SUCCESS;
}

void h_FltObjectDereference(PVOID Object) {
    uint64_t ObjUc = (uint64_t)Object;
    if (!ObjUc) return;
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    if (auto It = gFltFilters.find(ObjUc); It != gFltFilters.end() && It->second.RefCount > 0) {
        It->second.RefCount--;
    } else if (auto It2 = gFltVolumes.find(ObjUc); It2 != gFltVolumes.end() && It2->second.RefCount > 0) {
        It2->second.RefCount--;
    } else if (auto It3 = gFltInstances.find(ObjUc); It3 != gFltInstances.end() && It3->second.RefCount > 0) {
        It3->second.RefCount--;
    }
}

void h_FltSetCallbackDataDirty(PVOID Data) {
    if (auto* Cbd = (FltCallbackDataRaw*)UcPtr(Data)) {
        Cbd->Flags |= kFltCallbackDataDirty;
    }
}

BOOLEAN h_FltIsCallbackDataDirty(PVOID Data) {
    if (const auto* Cbd = (const FltCallbackDataRaw*)UcPtr(Data)) {
        return (Cbd->Flags & kFltCallbackDataDirty) != 0 ? TRUE : FALSE;
    }
    return FALSE;
}

void h_FltClearCallbackDataDirty(PVOID Data) {
    if (auto* Cbd = (FltCallbackDataRaw*)UcPtr(Data)) {
        Cbd->Flags &= ~kFltCallbackDataDirty;
    }
}

PVOID h_FltGetRequestorProcess(PVOID Data) {
    (void)Data;
    return (PVOID)EPROCESS_BASE_UC;
}

ULONG h_FltGetRequestorProcessId(PVOID Data) {
    (void)Data;
    if (const auto* Proc = (const _EPROCESS*)UnicornMem::UcToHost(EPROCESS_BASE_UC)) {
        return (ULONG)(uintptr_t)OsLayout::GetProcessId(Proc);
    }
    return 4u;
}

NTSTATUS h_FltGetFilterInformation(PVOID Filter, uint32_t InfoClass, PVOID Buffer, ULONG BufSize, PULONG BytesReturned) {
    auto* HostRet = BytesReturned ? UcPtr(BytesReturned) : nullptr;
    if (HostRet) *HostRet = 0;
    uint64_t FilterUc = (uint64_t)Filter;
    std::wstring Name;
    uint32_t NumInst = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltFilters.find(FilterUc);
        if (It == gFltFilters.end()) return STATUS_INVALID_PARAMETER;
        Name = It->second.FilterName;
        NumInst = (uint32_t)It->second.Instances.size();
    }
    uint32_t NameBytes = (uint32_t)(Name.size() * sizeof(wchar_t));
    // FILTER_FULL_INFORMATION (0) and FILTER_AGGREGATE_BASIC_INFORMATION (1)
    if (InfoClass == 0u || InfoClass == 1u) {
        uint32_t HeaderSz = (InfoClass == 0u) ? 0x0Eu : 0x18u;
        uint32_t Required = HeaderSz + NameBytes;
        if (HostRet) *HostRet = Required;
        if (!Buffer || BufSize < Required) return kStatusBufferTooSmall;
        auto* Out = (uint8_t*)UcPtr(Buffer);
        if (!Out) return STATUS_INVALID_PARAMETER;
        memset(Out, 0, Required);
        if (InfoClass == 0u) {
            *(uint32_t*)(Out + 0x08) = NumInst;             // NumberOfInstances
            *(uint16_t*)(Out + 0x0C) = (uint16_t)NameBytes; // FilterNameLength
            if (NameBytes > 0) memcpy(Out + 0x0E, Name.data(), NameBytes);
        } else {
            *(uint32_t*)(Out + 0x04) = 1u;                  // FLTFL_AGGREGATE_INFO_IS_MINIFILTER
            *(uint32_t*)(Out + 0x0C) = NumInst;             // MiniFilter.NumberOfInstances
            *(uint16_t*)(Out + 0x10) = (uint16_t)NameBytes; // MiniFilter.FilterNameLength
            *(uint16_t*)(Out + 0x12) = 0x18u;               // MiniFilter.FilterNameBufferOffset
            if (NameBytes > 0) memcpy(Out + 0x18, Name.data(), NameBytes);
        }
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS h_FltGetDiskDeviceObject(PVOID Volume, PVOID* DiskDevice) {
    auto* HostOut = DiskDevice ? UcPtr(DiskDevice) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    auto It = gFltVolumes.find((uint64_t)Volume);
    if (It == gFltVolumes.end() || !It->second.DiskDeviceUc)
        return STATUS_INVALID_PARAMETER;
    *HostOut = (PVOID)It->second.DiskDeviceUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeFromInstance(PVOID Instance, PVOID* Volume) {
    auto* HostOut = Volume ? UcPtr(Volume) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    auto It = gFltInstances.find((uint64_t)Instance);
    if (It == gFltInstances.end()) return STATUS_INVALID_PARAMETER;
    auto Vit = gFltVolumes.find(It->second.VolumeUc);
    if (Vit == gFltVolumes.end()) return STATUS_INVALID_PARAMETER;
    Vit->second.RefCount++;
    *HostOut = (PVOID)It->second.VolumeUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetVolumeProperties(PVOID Volume, PVOID VolumeProperties, ULONG Length, PULONG LengthReturned) {
    auto* HostRet = LengthReturned ? UcPtr(LengthReturned) : nullptr;
    FltVolumeState Vol;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltVolumes.find((uint64_t)Volume);
        if (It == gFltVolumes.end()) {
            if (HostRet) *HostRet = 0;
            return STATUS_INVALID_PARAMETER;
        }
        Vol = It->second;
    }
    size_t StrBytes = (Vol.FsDriverName.size() + Vol.FsDeviceName.size() + Vol.RealDeviceName.size() + 3u) * sizeof(wchar_t);
    ULONG Required = (ULONG)(sizeof(FltVolumePropertiesRaw) + StrBytes);
    if (HostRet) *HostRet = Required;
    if (!VolumeProperties || Length < sizeof(FltVolumePropertiesRaw))
        return kStatusBufferTooSmall;
    auto* Out = (uint8_t*)UcPtr(VolumeProperties);
    if (!Out) return STATUS_INVALID_PARAMETER;
    memset(Out, 0, Length < Required ? Length : Required);
    auto* Props = (FltVolumePropertiesRaw*)Out;
    Props->DeviceType = Vol.DeviceType;
    Props->SectorSize = 512u;
    size_t Cursor = sizeof(FltVolumePropertiesRaw);
    uint64_t BaseUc = (uint64_t)VolumeProperties;
    WriteUcUnicodeString(Out, BaseUc, Cursor, &Props->FileSystemDriverName, Vol.FsDriverName, Length);
    WriteUcUnicodeString(Out, BaseUc, Cursor, &Props->FileSystemDeviceName, Vol.FsDeviceName, Length);
    WriteUcUnicodeString(Out, BaseUc, Cursor, &Props->RealDeviceName, Vol.RealDeviceName, Length);
    return (Length >= Required) ? STATUS_SUCCESS : kStatusBufferTooSmall;
}

NTSTATUS h_FltGetVolumeName(PVOID Volume, PUNICODE_STRING VolumeName, PULONG BufferSizeNeeded) {
    auto* HostNeed = BufferSizeNeeded ? UcPtr(BufferSizeNeeded) : nullptr;
    std::wstring Name;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltVolumes.find((uint64_t)Volume);
        if (It == gFltVolumes.end()) return STATUS_INVALID_PARAMETER;
        Name = It->second.VolumeName;
    }
    ULONG Bytes = (ULONG)(Name.size() * sizeof(wchar_t));
    if (HostNeed) *HostNeed = Bytes;
    if (!VolumeName) return kStatusBufferTooSmall;
    auto* HostUs = UcPtr(VolumeName);
    if (!HostUs) return STATUS_INVALID_PARAMETER;
    if (HostUs->MaximumLength < Bytes || !HostUs->Buffer)
        return kStatusBufferTooSmall;
    auto* Dst = UcPtr(HostUs->Buffer);
    if (!Dst) return STATUS_INVALID_PARAMETER;
    memcpy(Dst, Name.data(), Bytes);
    HostUs->Length = (USHORT)Bytes;
    return STATUS_SUCCESS;
}

NTSTATUS h_FltEnumerateVolumes(PVOID Filter, PVOID* VolumeList, ULONG VolumeListSize, PULONG NumberVolumesReturned) {
    (void)Filter;
    auto* HostRet = NumberVolumesReturned ? UcPtr(NumberVolumesReturned) : nullptr;
    std::vector<uint64_t> Vols;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        for (const auto& [VolUc, _] : gFltVolumes) Vols.push_back(VolUc);
    }
    if (HostRet) *HostRet = (ULONG)Vols.size();
    if (!VolumeList || VolumeListSize < (ULONG)Vols.size())
        return kStatusBufferTooSmall;
    auto* HostList = (uint64_t*)UcPtr(VolumeList);
    if (!HostList) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    for (size_t I = 0; I < Vols.size(); ++I) {
        HostList[I] = Vols[I];
        if (auto It = gFltVolumes.find(Vols[I]); It != gFltVolumes.end()) It->second.RefCount++;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_FltQueryVolumeInformation(PVOID Instance, PVOID IoStatusBlock, PVOID FsInformation, ULONG Length, uint32_t FsInformationClass) {
    (void)Instance;
    auto* HostIsb = (_IO_STATUS_BLOCK*)UcPtr(IoStatusBlock);
    auto* HostInfo = (uint8_t*)UcPtr(FsInformation);
    if (!HostInfo || Length == 0) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    ULONG Written = 0;
    if (FsInformationClass == 1u /*FileFsVolumeInformation*/) {
        static const wchar_t kLabel[] = L"System";
        ULONG Req = 24u + (ULONG)sizeof(kLabel) - sizeof(wchar_t);
        if (Length < Req) { St = kStatusBufferTooSmall; }
        else {
            memset(HostInfo, 0, Req);
            *(uint32_t*)(HostInfo + 0x08) = 0x1A2B3C4Du;
            *(uint32_t*)(HostInfo + 0x0C) = (ULONG)(sizeof(kLabel) - sizeof(wchar_t));
            memcpy(HostInfo + 0x12, kLabel, sizeof(kLabel) - sizeof(wchar_t));
            Written = Req;
        }
    } else if (FsInformationClass == 3u /*FileFsSizeInformation*/) {
        if (Length < 24u) { St = kStatusBufferTooSmall; }
        else {
            memset(HostInfo, 0, 24u);
            *(uint64_t*)(HostInfo + 0x00) = 0x01000000ULL;
            *(uint64_t*)(HostInfo + 0x08) = 0x00800000ULL;
            *(uint32_t*)(HostInfo + 0x10) = 8u;
            *(uint32_t*)(HostInfo + 0x14) = 512u;
            Written = 24u;
        }
    } else if (FsInformationClass == 5u /*FileFsAttributeInformation*/) {
        static const wchar_t kFs[] = L"NTFS";
        ULONG Req = 12u + (ULONG)(sizeof(kFs) - sizeof(wchar_t));
        if (Length < Req) { St = kStatusBufferTooSmall; }
        else {
            memset(HostInfo, 0, Req);
            *(uint32_t*)(HostInfo + 0x00) = 0x0003000Fu;
            *(uint32_t*)(HostInfo + 0x04) = 255u;
            *(uint32_t*)(HostInfo + 0x08) = (ULONG)(sizeof(kFs) - sizeof(wchar_t));
            memcpy(HostInfo + 0x0C, kFs, sizeof(kFs) - sizeof(wchar_t));
            Written = Req;
        }
    } else {
        St = STATUS_INVALID_PARAMETER;
    }
    if (HostIsb) { HostIsb->Status = St; HostIsb->Information = Written; }
    return St;
}

NTSTATUS h_FltAllocateCallbackData(PVOID Instance, PVOID FileObject, PVOID* RetNewCbdData) {
    auto* HostPtr = RetNewCbdData ? UcPtr(RetNewCbdData) : nullptr;
    if (!HostPtr) return STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentUc();
    uint64_t CbdUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltCallbackDataRaw), kFltCbdTag) : 0;
    uint64_t IopbUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltIoParameterBlockRaw), kFltIopbTag) : 0;
    if (!CbdUc || !IopbUc) {
        SafeFreePool(Uc, CbdUc);
        SafeFreePool(Uc, IopbUc);
        return kStatusInsufficientResources;
    }
    if (auto* CbdHost = (FltCallbackDataRaw*)UnicornMem::UcToHost(CbdUc)) {
        memset(CbdHost, 0, sizeof(*CbdHost));
        CbdHost->Thread = ETHREAD_BASE_UC;
        CbdHost->Iopb = IopbUc;
    }
    if (auto* IopbHost = (FltIoParameterBlockRaw*)UnicornMem::UcToHost(IopbUc)) {
        memset(IopbHost, 0, sizeof(*IopbHost));
        IopbHost->TargetInstance = (uint64_t)Instance;
        IopbHost->TargetFileObject = (uint64_t)FileObject;
    }
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        gFltCbdToIopb[CbdUc] = IopbUc;
    }
    *HostPtr = (PVOID)CbdUc;
    return STATUS_SUCCESS;
}

void h_FltFreeCallbackData(PVOID CbdData) {
    uint64_t CbdUc = (uint64_t)CbdData;
    if (!CbdUc) return;
    uint64_t IopbUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        auto It = gFltCbdToIopb.find(CbdUc);
        if (It != gFltCbdToIopb.end()) {
            IopbUc = It->second;
            gFltCbdToIopb.erase(It);
        }
    }
    auto* Uc = CurrentUc();
    SafeFreePool(Uc, IopbUc);
    SafeFreePool(Uc, CbdUc);
}

NTSTATUS h_FltPerformSynchronousIo(PVOID CbdData) {
    if (auto* Cbd = (FltCallbackDataRaw*)UcPtr(CbdData)) {
        Cbd->Status = 0;
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS h_FltCancellableWaitForSingleObject(PVOID Object, PLARGE_INTEGER Timeout, PVOID CbdData) {
    (void)CbdData;
    return h_KeWaitForSingleObject(Object, nullptr, nullptr, FALSE, Timeout);
}

NTSTATUS h_FltCancellableWaitForMultipleObjects(ULONG Count, PVOID* ObjectArray, uint32_t WaitType, PLARGE_INTEGER Timeout, PVOID WaitBlockArray, PVOID CbdData) {
    (void)CbdData;
    return h_KeWaitForMultipleObjects(Count, ObjectArray, WaitType, (_KWAIT_REASON)0, 0u, FALSE, Timeout, (_KWAIT_BLOCK*)WaitBlockArray);
}

PVOID h_FltGetRoutineAddress(const char* FltRoutineName) {
    auto* HostName = FltRoutineName ? UcPtr(FltRoutineName) : nullptr;
    if (!HostName) return nullptr;
    int Len = 0;
    for (int I = 0; I < 256 && HostName[I]; ++I) {
        if ((unsigned char)HostName[I] < 0x20 || (unsigned char)HostName[I] > 0x7E) return nullptr;
        Len++;
    }
    if (Len <= 0) return nullptr;
    std::string Name(HostName, Len);
    {
        std::shared_lock<std::shared_mutex> Guard(Provider::ProviderLock);
        std::string Prefixed = "fltmgr.sys!" + Name;
        if (auto It = Provider::function_providers.find(Prefixed); It != Provider::function_providers.end()) {
            PVOID Fn = It->second;
            Guard.unlock();
            return (PVOID)UnicornEmu::AllocateSentinel(Name.c_str(), Fn);
        }
        if (auto It = Provider::function_providers.find(Name); It != Provider::function_providers.end()) {
            PVOID Fn = It->second;
            Guard.unlock();
            return (PVOID)UnicornEmu::AllocateSentinel(Name.c_str(), Fn);
        }
    }
    bool FltMgrMapped = false, FoundInFltMgr = false;
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        std::string Low = Mod.Name;
        for (char& Ch : Low) Ch = (char)tolower((unsigned char)Ch);
        if (Low.find("fltmgr") != std::string::npos) {
            FltMgrMapped = true;
            if (Mod.Pe && Mod.Pe->GetExport(Name) != 0) FoundInFltMgr = true;
            break;
        }
    }
    if (FltMgrMapped && !FoundInFltMgr) return nullptr;
    static PVOID GenericFltStub = (PVOID)[](uint64_t A1, uint64_t A2, uint64_t A3, uint64_t A4) -> uint64_t {
        (void)A3; (void)A4;
        Logger::Log("{YEL}\t[FLT-STUB] unimplemented filter routine called a1=%llx a2=%llx{RESET}\n", A1, A2);
        return 0;
    };
    {
        std::lock_guard<std::mutex> Lk(gFltStubMu);
        if (auto It = gFltStubSentinels.find(Name); It != gFltStubSentinels.end()) return (PVOID)It->second;
    }
    RegisterFltExport(Name.c_str(), GenericFltStub);
    uint64_t Sentinel = UnicornEmu::AllocateSentinel(Name.c_str(), GenericFltStub);
    std::lock_guard<std::mutex> Lk(gFltStubMu);
    auto [It, Inserted] = gFltStubSentinels.emplace(Name, Sentinel);
    return (PVOID)It->second;
}

void FltExportSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    char Buf[160] = {};
    for (const auto& [FilterUc, Ent] : gFltFilters) {
        snprintf(Buf, sizeof(Buf), "flt\t0x%llx\t0x%llx\t0x%x\n",
            (unsigned long long)FilterUc,
            (unsigned long long)Ent.UnloadCallbackUc,
            Ent.UnloadInvoked ? 1u : 0u);
        Out << Buf;
    }
}

void FltImportSnapshotRow(uint64_t FilterUc, uint64_t UnloadCallbackUc, bool UnloadInvoked) {
    if (!FilterUc) return;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        FltFilterState St;
        St.FilterUc = FilterUc;
        St.UnloadCallbackUc = UnloadCallbackUc;
        St.UnloadInvoked = UnloadInvoked;
        gFltFilters[FilterUc] = std::move(St);
    }
    KevlarTelemetry::RecordFltFilter(FilterUc);
}

void FltResetSnapshotState() {
    FltMgr::ResetAll();
}

namespace FltMgr {

OpDispatchResult DispatchOperation(uint8_t MajorFunction, uint8_t MinorFunction, uint32_t Flags, const std::wstring& FilePath) {
    OpDispatchResult Out;
    struct OpTarget {
        uint64_t FilterUc = 0;
        uint64_t VolumeUc = 0;
        uint64_t InstanceUc = 0;
        uint64_t PreUc = 0;
        uint64_t PostUc = 0;
    };
    std::vector<OpTarget> Targets;
    {
        std::lock_guard<std::mutex> Guard(gFltStateMu);
        for (const auto& [FilterUc, Flt] : gFltFilters) {
            if (!Flt.FilteringStarted || Flt.Instances.empty()) continue;
            uint64_t InstUc = Flt.Instances.front();
            uint64_t VolUc = 0;
            if (auto Iit = gFltInstances.find(InstUc); Iit != gFltInstances.end()) VolUc = Iit->second.VolumeUc;
            for (const auto& Op : Flt.OpRegs) {
                if (Op.MajorFunction == MajorFunction) {
                    Targets.push_back(OpTarget{ FilterUc, VolUc, InstUc, Op.PreOperationUc, Op.PostOperationUc });
                }
            }
        }
    }
    if (Targets.empty()) return Out;
    auto* Uc = CurrentUc();
    if (!Uc) return Out;

    uint64_t FoUc = CreateSyntheticFileObject(Uc, FilePath.empty() ? L"\\Device\\HarddiskVolume3\\test.dat" : FilePath);
    uint64_t CbdUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltCallbackDataRaw), kFltCbdTag);
    uint64_t IopbUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltIoParameterBlockRaw), kFltIopbTag);
    uint64_t RelUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(FltRelatedObjectsRaw), kFltRelObjTag);
    uint64_t CompCtxSlotUc = UnicornMem::AllocatePoolWithTag(Uc, 8u, 'xCoF');
    if (!CbdUc || !IopbUc || !RelUc || !CompCtxSlotUc) {
        SafeFreePool(Uc, FoUc);
        SafeFreePool(Uc, CbdUc);
        SafeFreePool(Uc, IopbUc);
        SafeFreePool(Uc, RelUc);
        SafeFreePool(Uc, CompCtxSlotUc);
        Out.Status = kStatusInsufficientResources;
        return Out;
    }

    auto* CbdHost = (FltCallbackDataRaw*)UnicornMem::UcToHost(CbdUc);
    auto* IopbHost = (FltIoParameterBlockRaw*)UnicornMem::UcToHost(IopbUc);
    auto* RelHost = (FltRelatedObjectsRaw*)UnicornMem::UcToHost(RelUc);
    memset(CbdHost, 0, sizeof(*CbdHost));
    memset(IopbHost, 0, sizeof(*IopbHost));
    CbdHost->Flags = Flags;
    CbdHost->Thread = ETHREAD_BASE_UC;
    CbdHost->Iopb = IopbUc;
    IopbHost->MajorFunction = MajorFunction;
    IopbHost->MinorFunction = MinorFunction;
    IopbHost->TargetFileObject = FoUc;

    struct PendingPost {
        OpTarget Target;
        uint64_t CompletionContext = 0;
    };
    std::vector<PendingPost> Posts;
    bool CompletedInPre = false;

    for (const auto& T : Targets) {
        IopbHost->TargetInstance = T.InstanceUc;
        FillRelatedObjects(RelHost, T.FilterUc, T.VolumeUc, T.InstanceUc, FoUc);
        *(uint64_t*)UnicornMem::UcToHost(CompCtxSlotUc) = 0;
        uint32_t PreRes = kFltPreopSuccessWithCallback;
        if (T.PreUc != 0) {
            uint64_t RetRax = 0;
            UnicornEmu::InvokeGuestFunction(T.PreUc, CbdUc, RelUc, CompCtxSlotUc, 0, 3, &RetRax, 0);
            PreRes = (uint32_t)RetRax;
            Out.PreOpStatus = PreRes;
            Out.CallbacksInvoked++;
        }
        if (PreRes == kFltPreopComplete || PreRes == kFltPreopDisallowFastIo) {
            Out.Status = (NTSTATUS)CbdHost->Status;
            Out.Information = CbdHost->Information;
            CompletedInPre = true;
            break;
        }
        if (PreRes == kFltPreopSuccessWithCallback && T.PostUc != 0) {
            uint64_t CompCtx = *(const uint64_t*)UnicornMem::UcToHost(CompCtxSlotUc);
            Posts.push_back(PendingPost{ T, CompCtx });
        }
    }

    if (!CompletedInPre) {
        Out.Status = (NTSTATUS)CbdHost->Status;
        Out.Information = CbdHost->Information;
        for (auto It = Posts.rbegin(); It != Posts.rend(); ++It) {
            IopbHost->TargetInstance = It->Target.InstanceUc;
            FillRelatedObjects(RelHost, It->Target.FilterUc, It->Target.VolumeUc, It->Target.InstanceUc, FoUc);
            uint64_t RetRax = 0;
            UnicornEmu::InvokeGuestFunction(It->Target.PostUc, CbdUc, RelUc, It->CompletionContext, 0, 4, &RetRax, 0);
            Out.PostOpCalled++;
            Out.CallbacksInvoked++;
            Out.Status = (NTSTATUS)CbdHost->Status;
            Out.Information = CbdHost->Information;
        }
    }

    SafeFreePool(Uc, CompCtxSlotUc);
    SafeFreePool(Uc, RelUc);
    SafeFreePool(Uc, IopbUc);
    SafeFreePool(Uc, CbdUc);
    SafeFreePool(Uc, FoUc);
    return Out;
}

void RegisterExports() {
    RegisterFltExport("FltRegisterFilter", (PVOID)h_FltRegisterFilter);
    RegisterFltExport("FltStartFiltering", (PVOID)h_FltStartFiltering);
    RegisterFltExport("FltUnregisterFilter", (PVOID)h_FltUnregisterFilter);
    RegisterFltExport("FltObjectReference", (PVOID)h_FltObjectReference);
    RegisterFltExport("FltObjectDereference", (PVOID)h_FltObjectDereference);
    RegisterFltExport("FltGetFilterInformation", (PVOID)h_FltGetFilterInformation);
    RegisterFltExport("FltGetRoutineAddress", (PVOID)h_FltGetRoutineAddress);
    RegisterFltExport("FltSetCallbackDataDirty", (PVOID)h_FltSetCallbackDataDirty);
    RegisterFltExport("FltIsCallbackDataDirty", (PVOID)h_FltIsCallbackDataDirty);
    RegisterFltExport("FltClearCallbackDataDirty", (PVOID)h_FltClearCallbackDataDirty);
    RegisterFltExport("FltGetRequestorProcess", (PVOID)h_FltGetRequestorProcess);
    RegisterFltExport("FltGetRequestorProcessId", (PVOID)h_FltGetRequestorProcessId);
    RegisterFltExport("FltGetDiskDeviceObject", (PVOID)h_FltGetDiskDeviceObject);
    RegisterFltExport("FltGetVolumeFromInstance", (PVOID)h_FltGetVolumeFromInstance);
    RegisterFltExport("FltGetVolumeName", (PVOID)h_FltGetVolumeName);
    RegisterFltExport("FltEnumerateVolumes", (PVOID)h_FltEnumerateVolumes);
    RegisterFltExport("FltQueryVolumeInformation", (PVOID)h_FltQueryVolumeInformation);
    RegisterFltExport("FltGetVolumeProperties", (PVOID)h_FltGetVolumeProperties);
    RegisterFltExport("FltAllocateCallbackData", (PVOID)h_FltAllocateCallbackData);
    RegisterFltExport("FltFreeCallbackData", (PVOID)h_FltFreeCallbackData);
    RegisterFltExport("FltPerformSynchronousIo", (PVOID)h_FltPerformSynchronousIo);
    RegisterFltExport("FltCancellableWaitForSingleObject", (PVOID)h_FltCancellableWaitForSingleObject);
    RegisterFltExport("FltCancellableWaitForMultipleObjects", (PVOID)h_FltCancellableWaitForMultipleObjects);
    RegisterCommAndContextExports();
    RegisterFileAndWorkItemExports();
}

void ResetAll() {
    ResetCommAndContextState();
    std::lock_guard<std::mutex> Guard(gFltStateMu);
    gFltFilters.clear();
    gFltVolumes.clear();
    gFltInstances.clear();
    gFltCbdToIopb.clear();
    std::lock_guard<std::mutex> StubGuard(gFltStubMu);
    gFltStubSentinels.clear();
}

} // namespace FltMgr
