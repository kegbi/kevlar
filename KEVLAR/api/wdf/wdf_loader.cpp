#include "include/common.h"
#include "api/wdf/wdf_loader.h"
#include "api/wdf/wdf_func_enum.h"
#include "host/providers/provider.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr NTSTATUS kStatusNotImplemented = (NTSTATUS)0xC0000002L;
constexpr NTSTATUS kStatusNotSupported = (NTSTATUS)0xC00000BBL;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr uint64_t kDriverGlobalsAllocSize = 0x60ULL;

struct WdfBindEntry {
    uint64_t GlobalsUc = 0;
    uint64_t DriverObjUc = 0;
    uint64_t RegPathUc = 0;
    uint64_t BindInfoVa = 0;
};

// Strictly leaf mutex: never nested with gObjMu/gDevMapMu and never held across
// InvokeGuestFunction, UnicornMem::Allocate*/FreePool, PoolLock, or EngineLock.
std::mutex gBindsMu;
std::unordered_map<uint64_t, WdfBindEntry> gBinds;
uint64_t gFuncTableUc = 0;
std::vector<uint64_t> gSlotAddrs;

NTSTATUS h_WdfUnimplSlot() {
    return kStatusNotImplemented;
}

uint64_t EnsureFuncTableAllocated(uc_engine* Uc) {
    {
        std::lock_guard<std::mutex> Guard(gBindsMu);
        if (gFuncTableUc && gSlotAddrs.size() == WdfFuncEnum::kWdfSlotCount) {
            return gFuncTableUc;
        }
    }

    // Build sentinel addresses outside gBindsMu (AllocateSentinel takes EngineLock).
    std::vector<uint64_t> LocalSlots(WdfFuncEnum::kWdfSlotCount, 0);
    for (uint32_t Idx = 0; Idx < WdfFuncEnum::kWdfSlotCount; ++Idx) {
        std::string Name = "wdf!unimpl_slot_" + std::to_string(Idx);
        LocalSlots[Idx] = WdfInternal::AllocSlotSentinel(Name.c_str(), (PVOID)&h_WdfUnimplSlot);
    }

    WdfInternal::PopulateCoreSlots(LocalSlots.data());
    WdfInternal::PopulateDeviceSlots(LocalSlots.data());
    WdfInternal::PopulateUtilSlots(LocalSlots.data());
    WdfInternal::PopulateIoSyncSlots(LocalSlots.data());

    // ONE contiguous guest allocation for the entire WdfFunctions table (no per-slot uc_mem_map_ptr).
    const uint64_t TableBytes = (uint64_t)WdfFuncEnum::kWdfSlotCount * sizeof(uint64_t);
    uint64_t TableUc = UnicornMem::AllocateVariable(Uc, TableBytes, "WdfFuncTable");
    if (!TableUc) {
        Logger::Log("{RED}[WDF] Failed to allocate contiguous WdfFuncTable (%llu B){RESET}\n",
            (unsigned long long)TableBytes);
        return 0;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, TableUc, LocalSlots.data(), (size_t)TableBytes)) {
        WdfInternal::SafeFreePool(Uc, TableUc);
        return 0;
    }

    uint64_t ChosenTable = TableUc;
    bool FreeDuplicate = false;
    {
        std::lock_guard<std::mutex> Guard(gBindsMu);
        if (gFuncTableUc && gSlotAddrs.size() == WdfFuncEnum::kWdfSlotCount) {
            ChosenTable = gFuncTableUc;
            FreeDuplicate = true;
        } else {
            gFuncTableUc = TableUc;
            gSlotAddrs = std::move(LocalSlots);
        }
    }

    if (FreeDuplicate) {
        WdfInternal::SafeFreePool(Uc, TableUc);
    } else {
        Logger::Log("{GRN}[WDF] Initialized contiguous WdfFuncTable at 0x%llx (%u slots){RESET}\n",
            ChosenTable, WdfFuncEnum::kWdfSlotCount);
    }
    return ChosenTable;
}

NTSTATUS h_WdfVersionBind(
    uint64_t DriverObjectUc,
    uint64_t RegistryPathUc,
    uint64_t BindInfoVa,
    uint64_t ComponentGlobalsOutVa) {
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc || !BindInfoVa) return STATUS_INVALID_PARAMETER;

    WDF_BIND_INFO_X64 Info{};
    if (!UnicornMem::ReadGuestBytes(Uc, BindInfoVa, &Info, sizeof(Info))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Info.Size < sizeof(WDF_BIND_INFO_X64)) {
        Logger::Log("{YEL}[WDF] WdfVersionBind: invalid BindInfo.Size=0x%x{RESET}\n", Info.Size);
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t TableUc = EnsureFuncTableAllocated(Uc);
    if (!TableUc) return kStatusInsufficientResources;

    if (Info.FuncTable != 0) {
        // Real KMDF 1.x ABI: BindInfo->FuncTable is a pointer to the driver's
        // WDFFUNC* table pointer (e.g. WdfFunctions_01015 in .data), NOT an inline array.
        if (!UnicornMem::WriteGuestBytes(Uc, Info.FuncTable, &TableUc, sizeof(TableUc))) {
            Logger::Log("{RED}[WDF] WdfVersionBind: failed writing FuncTable ptr at 0x%llx{RESET}\n", Info.FuncTable);
            return STATUS_INVALID_PARAMETER;
        }
    } else {
        // Framework-supplied table pointer when caller leaves BindInfo->FuncTable == 0.
        Info.FuncTable = TableUc;
        if (Info.FuncCount == 0) Info.FuncCount = WdfFuncEnum::WdfFunctionTableNumEntries;
        UnicornMem::WriteGuestBytes(Uc, BindInfoVa + offsetof(WDF_BIND_INFO_X64, FuncCount), &Info.FuncCount, sizeof(Info.FuncCount));
        UnicornMem::WriteGuestBytes(Uc, BindInfoVa + offsetof(WDF_BIND_INFO_X64, FuncTable), &Info.FuncTable, sizeof(Info.FuncTable));
    }

    uint64_t GlobalsUc = UnicornMem::AllocateVariable(Uc, kDriverGlobalsAllocSize, "WdfDriverGlobals");
    if (!GlobalsUc) return kStatusInsufficientResources;

    WDF_DRIVER_GLOBALS_X64 Globals{};
    Globals.DriverTag = 'rfdW';
    std::wstring CompName;
    if (Info.Component) {
        wchar_t WBuf[32] = {};
        if (UnicornMem::ReadGuestBytes(Uc, Info.Component, WBuf, sizeof(WBuf) - sizeof(wchar_t))) {
            for (size_t I = 0; I < 31 && WBuf[I]; ++I) {
                Globals.DriverName[I] = (char)(WBuf[I] & 0x7F);
            }
        }
    }
    UnicornMem::WriteGuestBytes(Uc, GlobalsUc, &Globals, sizeof(Globals));

    if (ComponentGlobalsOutVa) {
        if (!UnicornMem::WriteGuestBytes(Uc, ComponentGlobalsOutVa, &GlobalsUc, sizeof(GlobalsUc))) {
            WdfInternal::SafeFreePool(Uc, GlobalsUc);
            return STATUS_INVALID_PARAMETER;
        }
    }
    if (Info.Module == 0) {
        UnicornMem::WriteGuestBytes(Uc, BindInfoVa + offsetof(WDF_BIND_INFO_X64, Module), &GlobalsUc, sizeof(GlobalsUc));
    }

    {
        std::lock_guard<std::mutex> Guard(gBindsMu);
        gBinds[GlobalsUc] = WdfBindEntry{ GlobalsUc, DriverObjectUc, RegistryPathUc, BindInfoVa };
    }

    Logger::Log("{GRN}[WDF] WdfVersionBind: v%u.%u.%u funcs=%u table=0x%llx globals=0x%llx drv=0x%llx{RESET}\n",
        Info.Version.Major, Info.Version.Minor, Info.Version.Build,
        Info.FuncCount, Info.FuncTable, GlobalsUc, DriverObjectUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfVersionUnbind(uint64_t RegistryPathUc, uint64_t BindInfoVa, uint64_t ComponentGlobals) {
    (void)RegistryPathUc;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t GlobalsUc = ComponentGlobals;
    if (!GlobalsUc && BindInfoVa && Uc) {
        WDF_BIND_INFO_X64 Info{};
        if (UnicornMem::ReadGuestBytes(Uc, BindInfoVa, &Info, sizeof(Info))) {
            GlobalsUc = Info.Module;
        }
    }

    bool Removed = false;
    {
        std::lock_guard<std::mutex> Guard(gBindsMu);
        auto It = gBinds.find(GlobalsUc);
        if (It != gBinds.end()) {
            gBinds.erase(It);
            Removed = true;
        }
    }

    if (GlobalsUc) {
        // Destroy owned objects & invoke cleanup/destroy callbacks outside gBindsMu.
        WdfInternal::DestroyObjectsForBind(GlobalsUc);
        if (Removed && WdfInternal::IsOwnedPoolBase(GlobalsUc)) {
            WdfInternal::SafeFreePool(Uc, GlobalsUc);
        }
    }

    Logger::Log("{GRN}[WDF] WdfVersionUnbind: globals=0x%llx removed=%d{RESET}\n", GlobalsUc, (int)Removed);
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfVersionBindClass(uint64_t BindInfoVa, uint64_t ComponentGlobals, uint64_t ClassBindInfoVa) {
    (void)BindInfoVa; (void)ComponentGlobals; (void)ClassBindInfoVa;
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfVersionUnbindClass(uint64_t BindInfoVa, uint64_t ComponentGlobals, uint64_t ClassBindInfoVa) {
    (void)BindInfoVa; (void)ComponentGlobals; (void)ClassBindInfoVa;
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfLdrQueryInterface(uint64_t InterfaceVa) {
    (void)InterfaceVa;
    return kStatusNotSupported;
}

void RegisterPair(const char* FnName, PVOID Fn) {
    Provider::AddFuncImplRaw(FnName, Fn, 4);
    std::string Qual = std::string("wdfldr.sys!") + FnName;
    Provider::AddFuncImplRaw(Qual.c_str(), Fn, 4);
}

} // namespace

namespace WdfInternal {

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedPoolBase(uint64_t UcAddr) {
    if (!UcAddr) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(UcAddr);
    return (It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr);
}

void SafeFreePool(uc_engine* Uc, uint64_t UcAddr) {
    if (IsOwnedPoolBase(UcAddr)) {
        UnicornMem::FreePool(Uc ? Uc : CurrentUc(), UcAddr);
    }
}

uint64_t AllocSlotSentinel(const char* Name, PVOID Fn) {
    return UnicornEmu::AllocateSentinel(Name, Fn, false);
}

bool LookupBind(uint64_t GlobalsUc, uint64_t& OutDriverObjUc, uint64_t& OutRegPathUc) {
    std::lock_guard<std::mutex> Guard(gBindsMu);
    auto It = gBinds.find(GlobalsUc);
    if (It == gBinds.end()) return false;
    OutDriverObjUc = It->second.DriverObjUc;
    OutRegPathUc = It->second.RegPathUc;
    return true;
}

} // namespace WdfInternal

void WdfLoader::RegisterWdfExports() {
    RegisterPair("WdfVersionBind", (PVOID)&h_WdfVersionBind);
    RegisterPair("WdfVersionUnbind", (PVOID)&h_WdfVersionUnbind);
    RegisterPair("WdfVersionBindClass", (PVOID)&h_WdfVersionBindClass);
    RegisterPair("WdfVersionUnbindClass", (PVOID)&h_WdfVersionUnbindClass);
    RegisterPair("WdfLdrQueryInterface", (PVOID)&h_WdfLdrQueryInterface);
}

void WdfLoader::ResetAll() {
    WdfInternal::ResetIoSyncState();
    WdfInternal::ResetUtilSyncState();
    WdfInternal::ResetCoreState();

    uint64_t TableUc = 0;
    std::vector<uint64_t> GlobalPtrs;
    {
        std::lock_guard<std::mutex> Guard(gBindsMu);
        TableUc = gFuncTableUc;
        gFuncTableUc = 0;
        gSlotAddrs.clear();
        GlobalPtrs.reserve(gBinds.size());
        for (const auto& [K, V] : gBinds) {
            (void)V;
            GlobalPtrs.push_back(K);
        }
        gBinds.clear();
    }

    uc_engine* Uc = WdfInternal::CurrentUc();
    for (uint64_t G : GlobalPtrs) {
        WdfInternal::SafeFreePool(Uc, G);
    }
    if (TableUc) {
        WdfInternal::SafeFreePool(Uc, TableUc);
    }
}
