#include "include/common.h"
#include "api/wdf/wdf_loader.h"
#include "api/wdf/wdf_func_enum.h"
#include "api/io/io_device.h"
#include "api/nt/nt_registry.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/registry/virtual_fs.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr uint64_t kFirstHandle = 0xFDF00001ULL;
constexpr uint64_t kHandleStep = 8ULL;
constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusNoSuchDevice = (NTSTATUS)0xC000000EL;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;
constexpr uint32_t kStatusPending = 0x00000103u;
constexpr uint32_t kMinObjAttrSize = 0x28u;
constexpr uint32_t kMinCtxInfoSize = 0x20u;
constexpr uint32_t kMinDrvCfgSize = 0x18u;

// Strictly leaf mutexes: never nested with each other or with gBindsMu,
// and never held across InvokeGuestFunction, Allocate*/FreePool, PoolLock, or EngineLock.
std::mutex gObjMu;
uint64_t gNextHandle = kFirstHandle;
std::unordered_map<uint64_t, std::shared_ptr<WdfInternal::WdfObjectRecord>> gObjects;
std::unordered_map<uint64_t, uint64_t> gCtxToHandle;
std::unordered_map<uint64_t, uint64_t> gDrvObjToWdf;
std::unordered_map<uint64_t, uint64_t> gWdmFoToWdf;

std::mutex gDevMapMu;
std::unordered_map<uint64_t, uint64_t> gWdmToWdfDev;

uint64_t gIrpDispatchSentinel = 0;
uint64_t gUnloadSentinel = 0;

struct CleanupItem {
    uint64_t Handle = 0;
    bool FirePnpStop = false;
    uint64_t EvtD0Exit = 0;
    uint64_t EvtReleaseHardware = 0;
    uint64_t EvtCleanup = 0;
    uint64_t EvtDestroy = 0;
    std::vector<WdfInternal::WdfContextSlot> Contexts;
    std::shared_ptr<WdfInternal::WdfObjectRecord> Record;
};

void CollectSubtreeLocked(uint64_t Handle, std::vector<uint64_t>& Order) {
    auto It = gObjects.find(Handle);
    if (It == gObjects.end() || !It->second || It->second->Deleting) return;
    It->second->Deleting = true;
    auto Kids = It->second->Children;
    It->second->Children.clear();
    // Detach from parent if any.
    uint64_t Parent = It->second->ParentHandle;
    It->second->ParentHandle = 0;
    if (Parent) {
        auto PIt = gObjects.find(Parent);
        if (PIt != gObjects.end() && PIt->second) {
            auto& Vec = PIt->second->Children;
            Vec.erase(std::remove(Vec.begin(), Vec.end(), Handle), Vec.end());
        }
    }
    // Depth-first: children cleaned up before parent.
    for (uint64_t Child : Kids) {
        CollectSubtreeLocked(Child, Order);
    }
    Order.push_back(Handle);
}

void FinalizeSubtree(const std::vector<uint64_t>& Order) {
    if (Order.empty()) return;
    std::vector<CleanupItem> Items;
    std::vector<uint64_t> UnmapDevs;
    Items.reserve(Order.size());
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        for (uint64_t H : Order) {
            auto It = gObjects.find(H);
            if (It == gObjects.end() || !It->second) continue;
            auto Rec = It->second;
            CleanupItem Item;
            Item.Handle = H;
            if (!Rec->CleanedUp) {
                Rec->CleanedUp = true;
                Item.EvtCleanup = Rec->EvtCleanupCallback;
            }
            if (!Rec->Destroyed) {
                Rec->Destroyed = true;
                Item.EvtDestroy = Rec->EvtDestroyCallback;
            }
            Item.Contexts = std::move(Rec->Contexts);
            Rec->Contexts.clear();
            for (const auto& C : Item.Contexts) {
                if (C.BufferUc) gCtxToHandle.erase(C.BufferUc);
            }
            if (Rec->Kind == WdfInternal::WdfObjKind::Driver && Rec->DriverObjUc) {
                auto DIt = gDrvObjToWdf.find(Rec->DriverObjUc);
                if (DIt != gDrvObjToWdf.end() && DIt->second == H) gDrvObjToWdf.erase(DIt);
            }
            if (Rec->Kind == WdfInternal::WdfObjKind::Device && !Rec->IsControl && Rec->PnpStarted) {
                Rec->PnpStarted = false;
                Item.FirePnpStop = true;
                Item.EvtD0Exit = Rec->EvtDeviceD0Exit;
                Item.EvtReleaseHardware = Rec->EvtDeviceReleaseHardware;
            }
            if (Rec->Kind == WdfInternal::WdfObjKind::Device && Rec->DevObjUc) {
                UnmapDevs.push_back(Rec->DevObjUc);
            }
            if (Rec->Kind == WdfInternal::WdfObjKind::FileObject && Rec->WdmFileObjUc) {
                auto FIt = gWdmFoToWdf.find(Rec->WdmFileObjUc);
                if (FIt != gWdmFoToWdf.end() && FIt->second == H) gWdmFoToWdf.erase(FIt);
            }
            Item.Record = Rec;
            Items.push_back(std::move(Item));
            gObjects.erase(It);
        }
    }
    for (uint64_t DevUc : UnmapDevs) {
        WdfInternal::UnmapWdmDevice(DevUc);
    }
    // Fire PnP/Power teardown strictly outside all mutexes BEFORE Cleanup/Destroy.
    for (auto& Item : Items) {
        if (!Item.FirePnpStop) continue;
        if (Item.EvtD0Exit) {
            UnicornEmu::InvokeGuestFunction(Item.EvtD0Exit, Item.Handle, kWdfPowerDeviceD3Final, 0, 0, 2, nullptr, 0);
        }
        if (Item.EvtReleaseHardware) {
            UnicornEmu::InvokeGuestFunction(Item.EvtReleaseHardware, Item.Handle, 0, 0, 0, 2, nullptr, 0);
        }
    }
    // Invoke callbacks outside all mutexes in KMDF order: Cleanup then Destroy.
    for (auto& Item : Items) {
        if (Item.EvtCleanup) {
            UnicornEmu::InvokeGuestFunction(Item.EvtCleanup, Item.Handle, 0, 0, 0, 1, nullptr, 0);
        }
        if (Item.EvtDestroy) {
            UnicornEmu::InvokeGuestFunction(Item.EvtDestroy, Item.Handle, 0, 0, 0, 1, nullptr, 0);
        }
    }
    uc_engine* Uc = WdfInternal::CurrentUc();
    for (auto& Item : Items) {
        for (const auto& C : Item.Contexts) {
            if (C.BufferUc) WdfInternal::SafeFreePool(Uc, C.BufferUc);
        }
        if (Item.Record) {
            WdfInternal::FreeRecordResources(*Item.Record);
        }
    }
}

uint64_t WdfIrpDispatchSentinel(uint64_t DevObjUc, uint64_t IrpUc) {
    return (uint64_t)(uint32_t)WdfInternal::DispatchWdmIrpToWdfQueue(DevObjUc, IrpUc);
}

void WdfDriverUnloadSentinel(uint64_t DriverObjUc) {
    uint64_t DrvHandle = 0;
    uint64_t UnloadFn = 0;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        auto It = gDrvObjToWdf.find(DriverObjUc);
        if (It != gDrvObjToWdf.end()) {
            DrvHandle = It->second;
            auto OIt = gObjects.find(DrvHandle);
            if (OIt != gObjects.end() && OIt->second) {
                UnloadFn = OIt->second->EvtDriverUnload;
            }
        }
    }
    if (UnloadFn && DrvHandle) {
        UnicornEmu::InvokeGuestFunction(UnloadFn, DrvHandle, 0, 0, 0, 1, nullptr, 0);
    }
    if (DrvHandle) {
        WdfInternal::DeleteObjectTree(DrvHandle, true);
    }
}

uint64_t EnsureUnloadSentinel() {
    if (!gUnloadSentinel) {
        gUnloadSentinel = WdfInternal::AllocSlotSentinel("wdf!driver_unload", (PVOID)&WdfDriverUnloadSentinel);
    }
    return gUnloadSentinel;
}

bool ReadCtxInfo(uint64_t InfoVa, WDF_OBJECT_CONTEXT_TYPE_INFO_X64& Out) {
    Out = {};
    if (!InfoVa) return false;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, InfoVa, &Sz, sizeof(Sz)) || Sz < kMinCtxInfoSize) return false;
    size_t ToRead = (Sz < sizeof(Out)) ? Sz : sizeof(Out);
    return UnicornMem::ReadGuestBytes(Uc, InfoVa, &Out, ToRead);
}


// ---------- Object & Context APIs ----------

uint64_t h_WdfObjectGetTypedContextWorker(uint64_t Globals, uint64_t Handle, uint64_t TypeInfoVa) {
    (void)Globals;
    if (!Handle || !TypeInfoVa) return 0;
    return WdfInternal::FindOrCreateContext(Handle, TypeInfoVa, 0, false, nullptr);
}

NTSTATUS h_WdfObjectAllocateContext(uint64_t Globals, uint64_t Handle, uint64_t AttrsVa, uint64_t ContextOutVa) {
    (void)Globals;
    if (!Handle || !AttrsVa) return STATUS_INVALID_PARAMETER;
    WDF_OBJECT_ATTRIBUTES_X64 Attrs{};
    if (!WdfInternal::ReadObjAttrs(AttrsVa, Attrs) || !Attrs.ContextTypeInfo) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t BufUc = WdfInternal::FindOrCreateContext(Handle, Attrs.ContextTypeInfo, Attrs.ContextSizeOverride, true, &St);
    if (St < 0) return St;
    if (ContextOutVa) {
        if (!UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), ContextOutVa, &BufUc, sizeof(BufUc))) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    return STATUS_SUCCESS;
}

uint64_t h_WdfObjectContextGetObject(uint64_t Globals, uint64_t ContextPtr) {
    (void)Globals;
    if (!ContextPtr) return 0;
    std::lock_guard<std::mutex> Guard(gObjMu);
    auto It = gCtxToHandle.find(ContextPtr);
    return (It != gCtxToHandle.end()) ? It->second : 0;
}

void h_WdfObjectReferenceActual(uint64_t Globals, uint64_t Handle, uint64_t Tag, uint32_t Line, uint64_t File) {
    (void)Globals; (void)Tag; (void)Line; (void)File;
    WdfInternal::ReferenceObject(Handle);
}

void h_WdfObjectDereferenceActual(uint64_t Globals, uint64_t Handle, uint64_t Tag, uint32_t Line, uint64_t File) {
    (void)Globals; (void)Tag; (void)Line; (void)File;
    WdfInternal::DereferenceObject(Handle);
}

NTSTATUS h_WdfObjectCreate(uint64_t Globals, uint64_t AttrsVa, uint64_t ObjectOutVa) {
    if (!ObjectOutVa) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(WdfInternal::WdfObjKind::Generic, Globals, AttrsVa, 0, &St);
    if (St < 0) return St;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), ObjectOutVa, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

void h_WdfObjectDelete(uint64_t Globals, uint64_t Object) {
    (void)Globals;
    if (Object) WdfInternal::DeleteObjectTree(Object, false);
}

// ---------- Driver APIs ----------

NTSTATUS h_WdfDriverCreate(
    uint64_t Globals,
    uint64_t DriverObjectUc,
    uint64_t RegistryPathUc,
    uint64_t DriverAttrsVa,
    uint64_t DriverConfigVa,
    uint64_t DriverOutVa) {
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc || !DriverConfigVa) return STATUS_INVALID_PARAMETER;

    uint32_t CfgSz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, DriverConfigVa, &CfgSz, sizeof(CfgSz)) || CfgSz < kMinDrvCfgSize) {
        return STATUS_INVALID_PARAMETER;
    }
    WDF_DRIVER_CONFIG_X64 Cfg{};
    UnicornMem::ReadGuestBytes(Uc, DriverConfigVa, &Cfg, (CfgSz < sizeof(Cfg)) ? CfgSz : sizeof(Cfg));

    uint64_t BindDrv = 0, BindReg = 0;
    WdfInternal::LookupBind(Globals, BindDrv, BindReg);
    if (!DriverObjectUc) DriverObjectUc = BindDrv ? BindDrv : DRIVER_OBJ_BASE_UC;
    if (!RegistryPathUc) RegistryPathUc = BindReg;

    std::wstring RegStr;
    if (RegistryPathUc) WdfInternal::ReadUnicodeString(RegistryPathUc, RegStr);

    uint64_t GuestUsUc = 0, GuestBufUc = 0;
    if (!RegStr.empty()) {
        GuestUsUc = WdfInternal::AllocGuestUnicodeString(Uc, RegStr, GuestBufUc);
    }

    NTSTATUS St = STATUS_SUCCESS;
    uint64_t DrvHandle = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Driver, Globals, DriverAttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.DriverObjUc = DriverObjectUc;
            Rec.RegPathStr = RegStr;
            Rec.RegPathUc = GuestUsUc;
            Rec.RegPathBufUc = GuestBufUc;
            Rec.EvtDriverDeviceAdd = Cfg.EvtDriverDeviceAdd;
            Rec.EvtDriverUnload = Cfg.EvtDriverUnload;
        });
    if (St < 0 || !DrvHandle) {
        WdfInternal::SafeFreePool(Uc, GuestBufUc);
        WdfInternal::SafeFreePool(Uc, GuestUsUc);
        return St < 0 ? St : kStatusInsufficientResources;
    }

    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        gDrvObjToWdf[DriverObjectUc] = DrvHandle;
    }

    if (Globals) {
        UnicornMem::WriteGuestBytes(Uc, Globals + offsetof(WDF_DRIVER_GLOBALS_X64, Driver), &DrvHandle, sizeof(DrvHandle));
    }
    if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DriverObjectUc)) {
        HostDrv->DriverUnload = reinterpret_cast<decltype(HostDrv->DriverUnload)>(EnsureUnloadSentinel());
    }
    if (DriverOutVa) {
        UnicornMem::WriteGuestBytes(Uc, DriverOutVa, &DrvHandle, sizeof(DrvHandle));
    }

    Logger::Log("{GRN}[WDF] WdfDriverCreate: handle=0x%llx drv=0x%llx devAdd=0x%llx unload=0x%llx{RESET}\n",
        DrvHandle, DriverObjectUc, Cfg.EvtDriverDeviceAdd, Cfg.EvtDriverUnload);
    return STATUS_SUCCESS;
}

uint64_t h_WdfDriverGetRegistryPath(uint64_t Globals, uint64_t Driver) {
    (void)Globals;
    uint64_t BufUc = 0;
    WdfInternal::AccessObjectConst(Driver, [&](const WdfInternal::WdfObjectRecord& Rec) {
        BufUc = Rec.RegPathBufUc;
    });
    return BufUc;
}

uint64_t h_WdfDriverWdmGetDriverObject(uint64_t Globals, uint64_t Driver) {
    (void)Globals;
    uint64_t DrvUc = 0;
    WdfInternal::AccessObjectConst(Driver, [&](const WdfInternal::WdfObjectRecord& Rec) {
        DrvUc = Rec.DriverObjUc;
    });
    return DrvUc;
}

uint64_t h_WdfWdmDriverGetWdfDriverHandle(uint64_t Globals, uint64_t DriverObjUc) {
    return WdfInternal::FindDriverHandleForObject(Globals, DriverObjUc);
}

NTSTATUS h_WdfDriverOpenParametersRegistryKey(
    uint64_t Globals, uint64_t Driver, uint32_t DesiredAccess, uint64_t KeyAttrsVa, uint64_t KeyOutVa) {
    if (!Driver || !KeyOutVa) return STATUS_INVALID_PARAMETER;
    std::wstring RegPath;
    WdfInternal::AccessObjectConst(Driver, [&](const WdfInternal::WdfObjectRecord& Rec) {
        RegPath = Rec.RegPathStr;
    });
    if (RegPath.empty()) RegPath = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\KevlarWdf";
    std::wstring ParamsPath = RegPath + L"\\Parameters";
    std::wstring LocalPath = VirtualReg::NtRegPathToLocalW(ParamsPath.c_str());
    if (!LocalPath.empty()) {
        std::error_code Ec;
        std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalPath), Ec);
    }
    (void)DesiredAccess;
    HANDLE VKey = LocalPath.empty() ? nullptr : VRegHandleManager::AllocateHandle(LocalPath);
    if (!VKey) return kStatusObjectNameNotFound;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t KeyH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::RegistryKey, Globals, KeyAttrsVa, Driver, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.RegKeyHandle = (uint64_t)(uintptr_t)VKey;
            Rec.RegKeyPath = ParamsPath;
        });
    if (St < 0 || !KeyH) {
        VRegHandleManager::FreeHandle(VKey);
        return St < 0 ? St : kStatusInsufficientResources;
    }
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), KeyOutVa, &KeyH, sizeof(KeyH))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

} // namespace

namespace WdfInternal {

bool ReadObjAttrs(uint64_t AttrsVa, WDF_OBJECT_ATTRIBUTES_X64& Out) {
    Out = {};
    if (!AttrsVa) return false;
    uc_engine* Uc = CurrentUc();
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, AttrsVa, &Sz, sizeof(Sz)) || Sz < kMinObjAttrSize) return false;
    size_t ToRead = (Sz < sizeof(Out)) ? Sz : sizeof(Out);
    return UnicornMem::ReadGuestBytes(Uc, AttrsVa, &Out, ToRead);
}

bool ReadUnicodeString(uint64_t UsVa, std::wstring& Out) {
    return UnicornMem::ReadGuestUnicodeString(CurrentUc(), UsVa, Out, 1024);
}

uint64_t AllocGuestUnicodeString(uc_engine* Uc, const std::wstring& Str, uint64_t& OutBufUc) {
    OutBufUc = 0;
    if (!Uc) Uc = CurrentUc();
    const size_t Chars = Str.size();
    const size_t BufBytes = (Chars + 1) * sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocateVariable(Uc, BufBytes, "WdfUnicodeBuf");
    uint64_t UsUc = UnicornMem::AllocateVariable(Uc, sizeof(UNICODE_STRING), "WdfUnicodeStr");
    if (!BufUc || !UsUc) {
        SafeFreePool(Uc, BufUc);
        SafeFreePool(Uc, UsUc);
        return 0;
    }
    UnicornMem::WriteGuestBytes(Uc, BufUc, Str.c_str(), BufBytes);
    UNICODE_STRING Us{};
    Us.Length = (USHORT)(Chars * sizeof(wchar_t));
    Us.MaximumLength = (USHORT)BufBytes;
    Us.Buffer = (PWSTR)BufUc;
    UnicornMem::WriteGuestBytes(Uc, UsUc, &Us, sizeof(Us));
    OutBufUc = BufUc;
    return UsUc;
}

bool WriteGuestUnicodeString(uc_engine* Uc, uint64_t UsVa, const std::wstring& Str) {
    if (!UsVa) return false;
    if (!Uc) Uc = CurrentUc();
    UNICODE_STRING Us{};
    if (!UnicornMem::ReadGuestBytes(Uc, UsVa, &Us, sizeof(Us))) return false;
    uint32_t Need = (uint32_t)(Str.size() * sizeof(wchar_t));
    if (!Us.Buffer || Us.MaximumLength < Need) return false;
    if (Need > 0 && !UnicornMem::WriteGuestBytes(Uc, (uint64_t)Us.Buffer, Str.c_str(), Need)) return false;
    Us.Length = (USHORT)Need;
    return UnicornMem::WriteGuestBytes(Uc, UsVa, &Us, sizeof(Us));
}

uint64_t CreateObject(
    WdfObjKind Kind, uint64_t BindGlobals, uint64_t AttrsVa, uint64_t DefaultParent,
    NTSTATUS* OutStatus, const std::function<void(WdfObjectRecord&)>& Init) {
    if (OutStatus) *OutStatus = STATUS_SUCCESS;
    WDF_OBJECT_ATTRIBUTES_X64 Attrs{};
    bool HasAttrs = ReadObjAttrs(AttrsVa, Attrs);
    uint64_t Parent = (HasAttrs && Attrs.ParentObject) ? Attrs.ParentObject : DefaultParent;

    auto Rec = std::make_shared<WdfObjectRecord>();
    Rec->Kind = Kind;
    Rec->BindGlobals = BindGlobals;
    Rec->ParentHandle = Parent;
    Rec->EvtCleanupCallback = HasAttrs ? Attrs.EvtCleanupCallback : 0;
    Rec->EvtDestroyCallback = HasAttrs ? Attrs.EvtDestroyCallback : 0;
    if (Init) Init(*Rec);

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        Handle = gNextHandle;
        gNextHandle += kHandleStep;
        Rec->Handle = Handle;
        gObjects[Handle] = Rec;
        if (Parent) {
            auto PIt = gObjects.find(Parent);
            if (PIt != gObjects.end() && PIt->second && !PIt->second->Deleting) {
                PIt->second->Children.push_back(Handle);
            } else {
                Rec->ParentHandle = 0;
            }
        }
    }

    if (HasAttrs && Attrs.ContextTypeInfo) {
        NTSTATUS CtxSt = STATUS_SUCCESS;
        FindOrCreateContext(Handle, Attrs.ContextTypeInfo, Attrs.ContextSizeOverride, true, &CtxSt);
        if (CtxSt < 0 && OutStatus) *OutStatus = CtxSt;
    }
    return Handle;
}

bool AccessObject(uint64_t Handle, const std::function<void(WdfObjectRecord&)>& Fn) {
    std::lock_guard<std::mutex> Guard(gObjMu);
    auto It = gObjects.find(Handle);
    if (It == gObjects.end() || !It->second) return false;
    Fn(*It->second);
    return true;
}

bool AccessObjectConst(uint64_t Handle, const std::function<void(const WdfObjectRecord&)>& Fn) {
    std::lock_guard<std::mutex> Guard(gObjMu);
    auto It = gObjects.find(Handle);
    if (It == gObjects.end() || !It->second) return false;
    Fn(*It->second);
    return true;
}

void ReferenceObject(uint64_t Handle) {
    std::lock_guard<std::mutex> Guard(gObjMu);
    auto It = gObjects.find(Handle);
    if (It != gObjects.end() && It->second) ++It->second->RefCount;
}

void DereferenceObject(uint64_t Handle) {
    std::vector<uint64_t> Order;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        auto It = gObjects.find(Handle);
        if (It == gObjects.end() || !It->second) return;
        if (--It->second->RefCount <= 0) CollectSubtreeLocked(Handle, Order);
    }
    FinalizeSubtree(Order);
}

void DeleteObjectTree(uint64_t Handle, bool Force) {
    (void)Force;
    std::vector<uint64_t> Order;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        CollectSubtreeLocked(Handle, Order);
    }
    FinalizeSubtree(Order);
}

void DestroyObjectsForBind(uint64_t BindGlobals) {
    std::vector<uint64_t> Roots;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        for (const auto& [H, Rec] : gObjects) {
            if (Rec && Rec->BindGlobals == BindGlobals && !Rec->Deleting && Rec->ParentHandle == 0) {
                Roots.push_back(H);
            }
        }
    }
    for (uint64_t R : Roots) DeleteObjectTree(R, true);
    // Clean up any orphaned objects for this bind.
    std::vector<uint64_t> Order;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        for (const auto& [H, Rec] : gObjects) {
            if (Rec && Rec->BindGlobals == BindGlobals && !Rec->Deleting) CollectSubtreeLocked(H, Order);
        }
    }
    FinalizeSubtree(Order);
}

uint64_t FindOrCreateContext(uint64_t Handle, uint64_t TypeInfoVa, uint64_t SizeOverride, bool CreateIfMissing, NTSTATUS* OutStatus) {
    if (OutStatus) *OutStatus = STATUS_SUCCESS;
    WDF_OBJECT_CONTEXT_TYPE_INFO_X64 Info{};
    if (!ReadCtxInfo(TypeInfoVa, Info)) {
        if (OutStatus) *OutStatus = STATUS_INVALID_PARAMETER;
        return 0;
    }
    uint64_t Unique = Info.UniqueType ? Info.UniqueType : TypeInfoVa;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        auto It = gObjects.find(Handle);
        if (It == gObjects.end() || !It->second) {
            if (OutStatus) *OutStatus = STATUS_INVALID_HANDLE;
            return 0;
        }
        for (const auto& C : It->second->Contexts) {
            if (C.UniqueTypeVa == Unique || C.TypeInfoVa == TypeInfoVa) return C.BufferUc;
        }
    }
    if (!CreateIfMissing) return 0;

    uint64_t Sz = SizeOverride ? SizeOverride : Info.ContextSize;
    if (Sz < 8) Sz = 8;
    uc_engine* Uc = CurrentUc();
    uint64_t BufUc = UnicornMem::AllocateVariable(Uc, Sz, "WdfTypedContext");
    if (!BufUc) {
        if (OutStatus) *OutStatus = kStatusInsufficientResources;
        return 0;
    }

    bool Attached = false;
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        auto It = gObjects.find(Handle);
        if (It != gObjects.end() && It->second && !It->second->Deleting) {
            It->second->Contexts.push_back(WdfContextSlot{ TypeInfoVa, Unique, BufUc, Sz });
            gCtxToHandle[BufUc] = Handle;
            Attached = true;
        }
    }
    if (!Attached) {
        SafeFreePool(Uc, BufUc);
        if (OutStatus) *OutStatus = STATUS_INVALID_HANDLE;
        return 0;
    }
    return BufUc;
}

uint64_t FindDriverHandleForObject(uint64_t BindGlobals, uint64_t DriverObjUc) {
    std::lock_guard<std::mutex> Guard(gObjMu);
    if (DriverObjUc) {
        auto It = gDrvObjToWdf.find(DriverObjUc);
        if (It != gDrvObjToWdf.end()) return It->second;
    }
    for (const auto& [H, Rec] : gObjects) {
        if (Rec && Rec->Kind == WdfObjKind::Driver && (!BindGlobals || Rec->BindGlobals == BindGlobals)) return H;
    }
    return 0;
}

void MapWdmDeviceToWdf(uint64_t DevObjUc, uint64_t WdfDevice) {
    std::lock_guard<std::mutex> Guard(gDevMapMu);
    gWdmToWdfDev[DevObjUc] = WdfDevice;
}
void UnmapWdmDevice(uint64_t DevObjUc) {
    std::lock_guard<std::mutex> Guard(gDevMapMu);
    gWdmToWdfDev.erase(DevObjUc);
}
uint64_t LookupWdfDeviceForWdm(uint64_t DevObjUc) {
    std::lock_guard<std::mutex> Guard(gDevMapMu);
    auto It = gWdmToWdfDev.find(DevObjUc);
    return (It != gWdmToWdfDev.end()) ? It->second : 0;
}
uint64_t GetIrpDispatchSentinel() {
    if (!gIrpDispatchSentinel) {
        gIrpDispatchSentinel = AllocSlotSentinel("wdf!irp_dispatch", (PVOID)&WdfIrpDispatchSentinel);
    }
    return gIrpDispatchSentinel;
}

void FreeRecordResources(WdfObjectRecord& Rec) {
    uc_engine* Uc = CurrentUc();
    if (Rec.RegPathBufUc) SafeFreePool(Uc, Rec.RegPathBufUc);
    if (Rec.RegPathUc) SafeFreePool(Uc, Rec.RegPathUc);
    if (Rec.StrBufUc) SafeFreePool(Uc, Rec.StrBufUc);
    if (Rec.StrUsUc) SafeFreePool(Uc, Rec.StrUsUc);
    if (Rec.MemOwnsBuf && Rec.MemBufUc) SafeFreePool(Uc, Rec.MemBufUc);
    if (Rec.ReqFormatBufUc) SafeFreePool(Uc, Rec.ReqFormatBufUc);
    if (Rec.SyncObjUc) SafeFreePool(Uc, Rec.SyncObjUc);
    if (Rec.AuxObjUc) SafeFreePool(Uc, Rec.AuxObjUc);
    if (Rec.WorkItemDoneEvent) {
        CloseHandle(Rec.WorkItemDoneEvent);
        Rec.WorkItemDoneEvent = nullptr;
    }
    if (Rec.Kind == WdfObjKind::RegistryKey && Rec.RegKeyHandle) {
        HANDLE K = (HANDLE)(uintptr_t)Rec.RegKeyHandle;
        if (VRegHandleManager::IsVRegHandle(K)) VRegHandleManager::FreeHandle(K);
        Rec.RegKeyHandle = 0;
    }
    Rec.RegPathBufUc = Rec.RegPathUc = Rec.StrBufUc = Rec.StrUsUc = 0;
    Rec.MemBufUc = Rec.ReqFormatBufUc = Rec.SyncObjUc = Rec.AuxObjUc = 0;
}

void ClaimUnstartedNonControlDevices(uint64_t DrvHandle, std::vector<PnpStartItem>& Out) {
    Out.clear();
    std::lock_guard<std::mutex> Guard(gObjMu);
    for (const auto& [H, Rec] : gObjects) {
        if (!Rec || Rec->Deleting) continue;
        if (Rec->Kind != WdfObjKind::Device || Rec->IsControl || Rec->PnpStarted) continue;
        if (DrvHandle && Rec->DriverHandle != DrvHandle) continue;
        Rec->PnpStarted = true;
        Out.push_back(PnpStartItem{ H, Rec->EvtDevicePrepareHardware, Rec->EvtDeviceD0Entry });
    }
}

uint64_t LookupWdfFileObject(uint64_t WdmFileObjUc) {
    if (!WdmFileObjUc) return 0;
    std::lock_guard<std::mutex> Guard(gObjMu);
    auto It = gWdmFoToWdf.find(WdmFileObjUc);
    if (It == gWdmFoToWdf.end()) return 0;
    auto OIt = gObjects.find(It->second);
    if (OIt == gObjects.end() || !OIt->second || OIt->second->Deleting) return 0;
    return It->second;
}

void UnmapWdfFileObject(uint64_t WdmFileObjUc) {
    if (!WdmFileObjUc) return;
    std::lock_guard<std::mutex> Guard(gObjMu);
    gWdmFoToWdf.erase(WdmFileObjUc);
}

uint64_t MapOrCreateWdfFileObject(uint64_t DevHandle, uint64_t WdmFileObjUc) {
    uint64_t BindGlobals = 0;
    bool HasAttrs = false;
    WDF_OBJECT_ATTRIBUTES_X64 SavedAttrs{};
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        if (WdmFileObjUc) {
            auto It = gWdmFoToWdf.find(WdmFileObjUc);
            if (It != gWdmFoToWdf.end()) {
                auto OIt = gObjects.find(It->second);
                if (OIt != gObjects.end() && OIt->second && !OIt->second->Deleting) {
                    return It->second;
                }
            }
        }
        auto DIt = gObjects.find(DevHandle);
        if (DIt != gObjects.end() && DIt->second) {
            BindGlobals = DIt->second->BindGlobals;
            HasAttrs = DIt->second->HasFileObjAttrs;
            SavedAttrs = DIt->second->FileObjAttrs;
        }
    }

    NTSTATUS St = STATUS_SUCCESS;
    uint64_t FoH = CreateObject(
        WdfObjKind::FileObject, BindGlobals, 0, DevHandle, &St,
        [&](WdfObjectRecord& Rec) {
            Rec.WdmFileObjUc = WdmFileObjUc;
            Rec.FileObjDevHandle = DevHandle;
            if (HasAttrs) {
                Rec.EvtCleanupCallback = SavedAttrs.EvtCleanupCallback;
                Rec.EvtDestroyCallback = SavedAttrs.EvtDestroyCallback;
            }
        });
    if (!FoH) return 0;

    if (HasAttrs && SavedAttrs.ContextTypeInfo) {
        FindOrCreateContext(FoH, SavedAttrs.ContextTypeInfo, SavedAttrs.ContextSizeOverride, true, nullptr);
    }

    if (WdmFileObjUc) {
        uint64_t Existing = 0;
        {
            std::lock_guard<std::mutex> Guard(gObjMu);
            auto It = gWdmFoToWdf.find(WdmFileObjUc);
            if (It != gWdmFoToWdf.end()) {
                auto OIt = gObjects.find(It->second);
                if (OIt != gObjects.end() && OIt->second && !OIt->second->Deleting) {
                    Existing = It->second;
                }
            }
            if (!Existing) {
                gWdmFoToWdf[WdmFileObjUc] = FoH;
            }
        }
        if (Existing) {
            DeleteObjectTree(FoH, true);
            return Existing;
        }
    }
    return FoH;
}

void ResetCoreState() {
    {
        std::lock_guard<std::mutex> Guard(gObjMu);
        for (auto& [H, Rec] : gObjects) {
            if (Rec && Rec->WorkItemDoneEvent) {
                CloseHandle(Rec->WorkItemDoneEvent);
                Rec->WorkItemDoneEvent = nullptr;
            }
        }
        gObjects.clear();
        gCtxToHandle.clear();
        gDrvObjToWdf.clear();
        gWdmFoToWdf.clear();
        gNextHandle = kFirstHandle;
    }
    {
        std::lock_guard<std::mutex> Guard(gDevMapMu);
        gWdmToWdfDev.clear();
    }
    gIrpDispatchSentinel = 0;
    gUnloadSentinel = 0;
}

void PopulateCoreSlots(uint64_t* S) {
    using namespace WdfFuncEnum;
    S[WdfObjectGetTypedContextWorkerTableIndex] = AllocSlotSentinel("wdf!WdfObjectGetTypedContextWorker", (PVOID)&h_WdfObjectGetTypedContextWorker);
    S[WdfObjectAllocateContextTableIndex] = AllocSlotSentinel("wdf!WdfObjectAllocateContext", (PVOID)&h_WdfObjectAllocateContext);
    S[WdfObjectContextGetObjectTableIndex] = AllocSlotSentinel("wdf!WdfObjectContextGetObject", (PVOID)&h_WdfObjectContextGetObject);
    S[WdfObjectReferenceActualTableIndex] = AllocSlotSentinel("wdf!WdfObjectReferenceActual", (PVOID)&h_WdfObjectReferenceActual);
    S[WdfObjectDereferenceActualTableIndex] = AllocSlotSentinel("wdf!WdfObjectDereferenceActual", (PVOID)&h_WdfObjectDereferenceActual);
    S[WdfObjectCreateTableIndex] = AllocSlotSentinel("wdf!WdfObjectCreate", (PVOID)&h_WdfObjectCreate);
    S[WdfObjectDeleteTableIndex] = AllocSlotSentinel("wdf!WdfObjectDelete", (PVOID)&h_WdfObjectDelete);

    S[WdfDriverCreateTableIndex] = AllocSlotSentinel("wdf!WdfDriverCreate", (PVOID)&h_WdfDriverCreate);
    S[WdfDriverGetRegistryPathTableIndex] = AllocSlotSentinel("wdf!WdfDriverGetRegistryPath", (PVOID)&h_WdfDriverGetRegistryPath);
    S[WdfDriverWdmGetDriverObjectTableIndex] = AllocSlotSentinel("wdf!WdfDriverWdmGetDriverObject", (PVOID)&h_WdfDriverWdmGetDriverObject);
    S[WdfDriverOpenParametersRegistryKeyTableIndex] = AllocSlotSentinel("wdf!WdfDriverOpenParametersRegistryKey", (PVOID)&h_WdfDriverOpenParametersRegistryKey);
    S[WdfWdmDriverGetWdfDriverHandleTableIndex] = AllocSlotSentinel("wdf!WdfWdmDriverGetWdfDriverHandle", (PVOID)&h_WdfWdmDriverGetWdfDriverHandle);

}

} // namespace WdfInternal
