#include "include/common.h"
#include "api/wdf/wdf_loader.h"
#include "api/wdf/wdf_func_enum.h"
#include "api/io/io_device.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/registry/virtual_fs.h"
#include <filesystem>
#include <string>

namespace {

constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusNoSuchDevice = (NTSTATUS)0xC000000EL;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;

void InstallWdfMajorFunctions(uint64_t DriverObjUc) {
    uint64_t Disp = WdfInternal::GetIrpDispatchSentinel();
    if (!DriverObjUc || !Disp) return;
    auto* Drv = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DriverObjUc);
    if (!Drv) return;
    static constexpr UCHAR kMajorFuncs[] = { 0x00, 0x02, 0x03, 0x04, 0x0E, 0x0F, 0x12 };
    for (UCHAR Mj : kMajorFuncs) {
        if (Drv->MajorFunction[Mj] == nullptr || (uint64_t)Drv->MajorFunction[Mj] == Disp) {
            Drv->MajorFunction[Mj] = reinterpret_cast<decltype(Drv->MajorFunction[0])>(Disp);
        }
    }
}


// ---------- Control & Device Init / Create APIs ----------

uint64_t h_WdfControlDeviceInitAllocate(uint64_t Globals, uint64_t Driver, uint64_t SddlUsVa) {
    std::wstring Sddl;
    if (SddlUsVa) WdfInternal::ReadUnicodeString(SddlUsVa, Sddl);
    return WdfInternal::CreateDeviceInitObj(Globals, Driver, 0, true, Sddl);
}

void h_WdfControlDeviceInitSetShutdownNotification(uint64_t Globals, uint64_t DevInit, uint64_t Callback, uint32_t Flags) {
    (void)Globals;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.EvtDeviceShutdownNotification = Callback;
        Rec.ShutdownFlags = (uint8_t)Flags;
    });
}

void h_WdfControlFinishInitializing(uint64_t Globals, uint64_t Device) {
    (void)Globals;
    uint64_t DevObjUc = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) {
        DevObjUc = Rec.DevObjUc;
    });
    if (auto* Dev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevObjUc)) {
        Dev->Flags &= ~0x80u; // Clear DO_DEVICE_INITIALIZING
    }
}

void h_WdfDeviceInitSetIoType(uint64_t Globals, uint64_t DevInit, uint32_t IoType) {
    (void)Globals;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.IoType = IoType; });
}
void h_WdfDeviceInitSetPnpPowerEventCallbacks(uint64_t Globals, uint64_t DevInit, uint64_t CbVa) {
    (void)Globals;
    if (!DevInit || !CbVa) return;
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc) return;
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, CbVa, &Sz, sizeof(Sz)) || Sz < 0x10u) return;
    WDF_PNPPOWER_EVENT_CALLBACKS_X64 Cb{};
    size_t ToRead = (Sz < sizeof(Cb)) ? Sz : sizeof(Cb);
    if (!UnicornMem::ReadGuestBytes(Uc, CbVa, &Cb, ToRead)) return;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.EvtDeviceD0Entry = Cb.EvtDeviceD0Entry;
        Rec.EvtDeviceD0Exit = Cb.EvtDeviceD0Exit;
        Rec.EvtDevicePrepareHardware = Cb.EvtDevicePrepareHardware;
        Rec.EvtDeviceReleaseHardware = Cb.EvtDeviceReleaseHardware;
    });
}
void h_WdfDeviceInitSetFileObjectConfig(uint64_t Globals, uint64_t DevInit, uint64_t CfgVa, uint64_t AttrsVa) {
    (void)Globals;
    if (!DevInit || !CfgVa) return;
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc) return;
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, CfgVa, &Sz, sizeof(Sz)) || Sz < sizeof(WDF_FILEOBJECT_CONFIG_X64)) return;
    WDF_FILEOBJECT_CONFIG_X64 Cfg{};
    if (!UnicornMem::ReadGuestBytes(Uc, CfgVa, &Cfg, sizeof(Cfg))) return;
    WDF_OBJECT_ATTRIBUTES_X64 Attrs{};
    bool HasAttrs = AttrsVa ? WdfInternal::ReadObjAttrs(AttrsVa, Attrs) : false;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.EvtDeviceFileCreate = Cfg.EvtDeviceFileCreate;
        Rec.EvtFileClose = Cfg.EvtFileClose;
        Rec.EvtFileCleanup = Cfg.EvtFileCleanup;
        Rec.AutoForwardCleanupClose = Cfg.AutoForwardCleanupClose;
        Rec.FileObjectClass = Cfg.FileObjectClass;
        Rec.HasFileObjAttrs = HasAttrs;
        Rec.FileObjAttrs = Attrs;
    });
}
void h_WdfDeviceInitSetDeviceClass(uint64_t Globals, uint64_t DevInit, uint64_t Guid) {
    (void)Globals; (void)DevInit; (void)Guid;
}
void h_WdfDeviceInitSetCharacteristics(uint64_t Globals, uint64_t DevInit, uint32_t Chars, uint8_t OrIn) {
    (void)Globals;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.Characteristics = OrIn ? (Rec.Characteristics | Chars) : Chars;
    });
}
void h_WdfDeviceInitSetExclusive(uint64_t Globals, uint64_t DevInit, uint8_t Excl) {
    (void)Globals;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.Exclusive = Excl; });
}
void h_WdfDeviceInitSetDeviceType(uint64_t Globals, uint64_t DevInit, uint32_t DevType) {
    (void)Globals;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.DeviceType = DevType; });
}
NTSTATUS h_WdfDeviceInitAssignName(uint64_t Globals, uint64_t DevInit, uint64_t NameUsVa) {
    (void)Globals;
    std::wstring Name;
    if (NameUsVa && !WdfInternal::ReadUnicodeString(NameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.DeviceName = Name; });
    return STATUS_SUCCESS;
}
NTSTATUS h_WdfDeviceInitAssignSDDLString(uint64_t Globals, uint64_t DevInit, uint64_t SddlUsVa) {
    (void)Globals;
    std::wstring Sddl;
    if (SddlUsVa && !WdfInternal::ReadUnicodeString(SddlUsVa, Sddl)) return STATUS_INVALID_PARAMETER;
    WdfInternal::AccessObject(DevInit, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.SddlString = Sddl; });
    return STATUS_SUCCESS;
}
void h_WdfDeviceInitFree(uint64_t Globals, uint64_t DevInit) {
    (void)Globals;
    if (DevInit) WdfInternal::DeleteObjectTree(DevInit, true);
}

NTSTATUS h_WdfDeviceCreate(uint64_t Globals, uint64_t DevInitPtrVa, uint64_t DevAttrsVa, uint64_t DevOutVa) {
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc || !DevInitPtrVa || !DevOutVa) return STATUS_INVALID_PARAMETER;

    uint64_t InitHandle = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, DevInitPtrVa, &InitHandle, sizeof(InitHandle)) || !InitHandle) {
        return STATUS_INVALID_PARAMETER;
    }

    WdfInternal::WdfObjectRecord InitCopy{};
    if (!WdfInternal::AccessObjectConst(InitHandle, [&](const WdfInternal::WdfObjectRecord& R) { InitCopy = R; })) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t DriverHandle = InitCopy.DriverHandle;
    uint64_t DriverObjUc = 0;
    if (DriverHandle) {
        WdfInternal::AccessObjectConst(DriverHandle, [&](const WdfInternal::WdfObjectRecord& R) { DriverObjUc = R.DriverObjUc; });
    }
    if (!DriverObjUc) {
        uint64_t DummyReg = 0;
        WdfInternal::LookupBind(Globals, DriverObjUc, DummyReg);
    }
    if (!DriverObjUc) DriverObjUc = DRIVER_OBJ_BASE_UC;

    uint64_t NameUsUc = 0, NameBufUc = 0;
    if (!InitCopy.DeviceName.empty()) {
        NameUsUc = WdfInternal::AllocGuestUnicodeString(Uc, InitCopy.DeviceName, NameBufUc);
    }
    uint64_t DevObjOutUc = UnicornMem::AllocateVariable(Uc, 8, "WdfDevObjOut");
    if (!DevObjOutUc) {
        WdfInternal::SafeFreePool(Uc, NameBufUc);
        WdfInternal::SafeFreePool(Uc, NameUsUc);
        return kStatusInsufficientResources;
    }

    NTSTATUS IoSt = h_IoCreateDevice(
        (_DRIVER_OBJECT*)DriverObjUc, 0x20, (PUNICODE_STRING)NameUsUc,
        InitCopy.DeviceType ? InitCopy.DeviceType : 0x22u, InitCopy.Characteristics,
        InitCopy.Exclusive, (_DEVICE_OBJECT**)DevObjOutUc);

    uint64_t DevObjUc = 0;
    UnicornMem::ReadGuestBytes(Uc, DevObjOutUc, &DevObjUc, sizeof(DevObjUc));
    WdfInternal::SafeFreePool(Uc, DevObjOutUc);
    WdfInternal::SafeFreePool(Uc, NameBufUc);
    WdfInternal::SafeFreePool(Uc, NameUsUc);
    if (IoSt < 0 || !DevObjUc) return IoSt < 0 ? IoSt : kStatusInsufficientResources;

    if (auto* DevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevObjUc)) {
        if (InitCopy.IoType == 2) DevHost->Flags |= 0x04u;      // DO_BUFFERED_IO
        else if (InitCopy.IoType == 3) DevHost->Flags |= 0x10u; // DO_DIRECT_IO
    }

    InstallWdfMajorFunctions(DriverObjUc);

    NTSTATUS ObjSt = STATUS_SUCCESS;
    uint64_t DevHandle = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Device, Globals, DevAttrsVa, DriverHandle, &ObjSt,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.DevObjUc = DevObjUc;
            Rec.AttachedDevUc = InitCopy.PdoObjUc ? InitCopy.PdoObjUc : DevObjUc;
            Rec.PdoObjUc = InitCopy.PdoObjUc;
            Rec.DriverHandle = DriverHandle;
            Rec.DriverObjUc = DriverObjUc;
            Rec.DeviceName = InitCopy.DeviceName;
            Rec.IoType = InitCopy.IoType;
            Rec.IsControl = InitCopy.IsControl;
            Rec.EvtDeviceShutdownNotification = InitCopy.EvtDeviceShutdownNotification;
            Rec.EvtDevicePrepareHardware = InitCopy.EvtDevicePrepareHardware;
            Rec.EvtDeviceReleaseHardware = InitCopy.EvtDeviceReleaseHardware;
            Rec.EvtDeviceD0Entry = InitCopy.EvtDeviceD0Entry;
            Rec.EvtDeviceD0Exit = InitCopy.EvtDeviceD0Exit;
            Rec.EvtDeviceFileCreate = InitCopy.EvtDeviceFileCreate;
            Rec.EvtFileClose = InitCopy.EvtFileClose;
            Rec.EvtFileCleanup = InitCopy.EvtFileCleanup;
            Rec.AutoForwardCleanupClose = InitCopy.AutoForwardCleanupClose;
            Rec.FileObjectClass = InitCopy.FileObjectClass;
            Rec.HasFileObjAttrs = InitCopy.HasFileObjAttrs;
            Rec.FileObjAttrs = InitCopy.FileObjAttrs;
        });
    if (ObjSt < 0 || !DevHandle) return ObjSt < 0 ? ObjSt : kStatusInsufficientResources;

    WdfInternal::MapWdmDeviceToWdf(DevObjUc, DevHandle);
    uint64_t Zero = 0;
    UnicornMem::WriteGuestBytes(Uc, DevInitPtrVa, &Zero, sizeof(Zero));
    UnicornMem::WriteGuestBytes(Uc, DevOutVa, &DevHandle, sizeof(DevHandle));
    WdfInternal::DeleteObjectTree(InitHandle, true);

    Logger::Log("{GRN}[WDF] WdfDeviceCreate: wdf=0x%llx wdm=0x%llx name='%ls' ctrl=%u{RESET}\n",
        DevHandle, DevObjUc, InitCopy.DeviceName.c_str(), (unsigned)InitCopy.IsControl);
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfDeviceCreateSymbolicLink(uint64_t Globals, uint64_t Device, uint64_t SymLinkUsVa) {
    (void)Globals;
    uc_engine* Uc = WdfInternal::CurrentUc();
    std::wstring LinkStr, DevName;
    if (!SymLinkUsVa || !WdfInternal::ReadUnicodeString(SymLinkUsVa, LinkStr)) return STATUS_INVALID_PARAMETER;
    WdfInternal::AccessObject(Device, [&](WdfInternal::WdfObjectRecord& Rec) {
        DevName = Rec.DeviceName;
        Rec.SymLinkName = LinkStr;
    });
    if (DevName.empty()) return STATUS_INVALID_PARAMETER;
    uint64_t LinkBuf = 0, DevBuf = 0;
    uint64_t LinkUs = WdfInternal::AllocGuestUnicodeString(Uc, LinkStr, LinkBuf);
    uint64_t DevUs = WdfInternal::AllocGuestUnicodeString(Uc, DevName, DevBuf);
    NTSTATUS St = h_IoCreateSymbolicLink((PUNICODE_STRING)LinkUs, (PUNICODE_STRING)DevUs);
    WdfInternal::SafeFreePool(Uc, DevBuf);
    WdfInternal::SafeFreePool(Uc, DevUs);
    WdfInternal::SafeFreePool(Uc, LinkBuf);
    WdfInternal::SafeFreePool(Uc, LinkUs);
    return St;
}

NTSTATUS h_WdfDeviceCreateDeviceInterface(uint64_t Globals, uint64_t Device, uint64_t GuidVa, uint64_t RefStrUsVa) {
    (void)Globals;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t DevObjUc = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) {
        DevObjUc = Rec.PdoObjUc ? Rec.PdoObjUc : Rec.DevObjUc;
    });
    if (!DevObjUc || !GuidVa) return STATUS_INVALID_PARAMETER;
    uint64_t OutUsUc = UnicornMem::AllocateVariable(Uc, sizeof(UNICODE_STRING), "WdfIfcLink");
    NTSTATUS St = h_IoRegisterDeviceInterface((_DEVICE_OBJECT*)DevObjUc, (const GUID*)GuidVa, (PUNICODE_STRING)RefStrUsVa, (PUNICODE_STRING)OutUsUc);
    if (St >= 0 && OutUsUc) {
        h_IoSetDeviceInterfaceState((PUNICODE_STRING)OutUsUc, TRUE);
        std::wstring IfcStr;
        if (WdfInternal::ReadUnicodeString(OutUsUc, IfcStr)) {
            WdfInternal::AccessObject(Device, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.InterfaceLink = IfcStr; });
        }
    }
    WdfInternal::SafeFreePool(Uc, OutUsUc);
    return St;
}

uint64_t h_WdfDeviceWdmGetDeviceObject(uint64_t Globals, uint64_t Device) {
    (void)Globals;
    uint64_t DevUc = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) { DevUc = Rec.DevObjUc; });
    return DevUc;
}
uint64_t h_WdfDeviceWdmGetAttachedDevice(uint64_t Globals, uint64_t Device) {
    (void)Globals;
    uint64_t AttUc = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) {
        AttUc = Rec.AttachedDevUc ? Rec.AttachedDevUc : Rec.DevObjUc;
    });
    return AttUc;
}
uint64_t h_WdfWdmDeviceGetWdfDeviceHandle(uint64_t Globals, uint64_t DevObjUc) {
    (void)Globals;
    return WdfInternal::LookupWdfDeviceForWdm(DevObjUc);
}
uint64_t h_WdfDeviceGetDriver(uint64_t Globals, uint64_t Device) {
    (void)Globals;
    uint64_t DrvH = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) { DrvH = Rec.DriverHandle; });
    return DrvH;
}
uint64_t h_WdfDeviceGetIoTarget(uint64_t Globals, uint64_t Device) {
    uint64_t Existing = 0, DevObjUc = 0;
    WdfInternal::AccessObjectConst(Device, [&](const WdfInternal::WdfObjectRecord& Rec) {
        Existing = Rec.IoTargetHandle;
        DevObjUc = Rec.AttachedDevUc ? Rec.AttachedDevUc : Rec.DevObjUc;
    });
    if (Existing) return Existing;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t TargetH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::IoTarget, Globals, 0, Device, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) { Rec.DevObjUc = DevObjUc; });
    if (TargetH) {
        WdfInternal::AccessObject(Device, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.IoTargetHandle = TargetH; });
    }
    return TargetH;
}
NTSTATUS h_WdfDeviceOpenRegistryKey(uint64_t Globals, uint64_t Device, uint32_t KeyType, uint32_t Access, uint64_t AttrsVa, uint64_t KeyOutVa) {
    (void)KeyType; (void)Access;
    if (!Device || !KeyOutVa) return STATUS_INVALID_PARAMETER;
    std::wstring Path = L"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\KevlarWdf\\0000\\Device Parameters";
    std::wstring Local = VirtualReg::NtRegPathToLocalW(Path.c_str());
    if (!Local.empty()) {
        std::error_code Ec;
        std::filesystem::create_directories(VirtualReg::ToLongFsPathW(Local), Ec);
    }
    HANDLE VKey = Local.empty() ? nullptr : VRegHandleManager::AllocateHandle(Local);
    if (!VKey) return kStatusObjectNameNotFound;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t KeyH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::RegistryKey, Globals, AttrsVa, Device, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.RegKeyHandle = (uint64_t)(uintptr_t)VKey;
            Rec.RegKeyPath = Path;
        });
    if (St < 0 || !KeyH) { VRegHandleManager::FreeHandle(VKey); return kStatusInsufficientResources; }
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), KeyOutVa, &KeyH, sizeof(KeyH))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
void h_WdfDeviceSetStaticStopRemove(uint64_t Globals, uint64_t Device, uint8_t Stoppable) { (void)Globals; (void)Device; (void)Stoppable; }
void h_WdfDeviceSetPnpCapabilities(uint64_t Globals, uint64_t Device, uint64_t Caps) { (void)Globals; (void)Device; (void)Caps; }
void h_WdfDeviceSetPowerCapabilities(uint64_t Globals, uint64_t Device, uint64_t Caps) { (void)Globals; (void)Device; (void)Caps; }
NTSTATUS h_WdfDeviceAssignS0IdleSettings(uint64_t Globals, uint64_t Device, uint64_t Settings) { (void)Globals; (void)Device; (void)Settings; return STATUS_SUCCESS; }
NTSTATUS h_WdfDeviceAssignSxWakeSettings(uint64_t Globals, uint64_t Device, uint64_t Settings) { (void)Globals; (void)Device; (void)Settings; return STATUS_SUCCESS; }
uint64_t h_WdfFdoInitWdmGetPhysicalDevice(uint64_t Globals, uint64_t DevInit) {
    (void)Globals;
    uint64_t Pdo = 0;
    WdfInternal::AccessObjectConst(DevInit, [&](const WdfInternal::WdfObjectRecord& Rec) { Pdo = Rec.PdoObjUc; });
    return Pdo;
}
NTSTATUS h_WdfFdoInitQueryProperty(uint64_t Globals, uint64_t DevInit, uint32_t Prop, uint32_t BufLen, uint64_t BufVa, uint64_t ResLenVa) {
    (void)Globals; (void)DevInit; (void)Prop;
    static const wchar_t kDesc[] = L"Kevlar Synthetic WDF Device";
    uint32_t Need = (uint32_t)sizeof(kDesc);
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (ResLenVa) UnicornMem::WriteGuestBytes(Uc, ResLenVa, &Need, sizeof(Need));
    if (BufLen < Need || !BufVa) return kStatusBufferTooSmall;
    return UnicornMem::WriteGuestBytes(Uc, BufVa, kDesc, Need) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}


uint64_t h_WdfDeviceGetFileObject(uint64_t Globals, uint64_t Device, uint64_t WdmFileObjUc) {
    (void)Globals;
    uint64_t FoH = WdfInternal::LookupWdfFileObject(WdmFileObjUc);
    if (!FoH || !Device) return FoH;
    uint64_t FoDev = 0;
    WdfInternal::AccessObjectConst(FoH, [&](const WdfInternal::WdfObjectRecord& Rec) { FoDev = Rec.FileObjDevHandle; });
    return (!FoDev || FoDev == Device) ? FoH : 0;
}
uint64_t h_WdfFileObjectGetDevice(uint64_t Globals, uint64_t FileObject) {
    (void)Globals;
    uint64_t DevH = 0;
    WdfInternal::AccessObjectConst(FileObject, [&](const WdfInternal::WdfObjectRecord& Rec) {
        DevH = Rec.FileObjDevHandle ? Rec.FileObjDevHandle : Rec.ParentHandle;
    });
    return DevH;
}
uint64_t h_WdfFileObjectWdmGetFileObject(uint64_t Globals, uint64_t FileObject) {
    (void)Globals;
    uint64_t WdmFo = 0;
    WdfInternal::AccessObjectConst(FileObject, [&](const WdfInternal::WdfObjectRecord& Rec) { WdmFo = Rec.WdmFileObjUc; });
    return WdmFo;
}

} // namespace

namespace WdfInternal {

uint64_t CreateDeviceInitObj(uint64_t Globals, uint64_t DriverHandle, uint64_t PdoObjUc, bool IsControl, const std::wstring& Sddl) {
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = CreateObject(
        WdfObjKind::DeviceInit, Globals, 0, DriverHandle, &St,
        [&](WdfObjectRecord& Rec) {
            Rec.DriverHandle = DriverHandle;
            Rec.PdoObjUc = PdoObjUc;
            Rec.IsControl = IsControl ? 1 : 0;
            Rec.SddlString = Sddl;
            Rec.IoType = 2;
            Rec.DeviceType = 0x22;
        });
    return (St >= 0) ? H : 0;
}

void PopulateDeviceSlots(uint64_t* S) {
    using namespace WdfFuncEnum;
    S[WdfControlDeviceInitAllocateTableIndex] = AllocSlotSentinel("wdf!WdfControlDeviceInitAllocate", (PVOID)&h_WdfControlDeviceInitAllocate);
    S[WdfControlDeviceInitSetShutdownNotificationTableIndex] = AllocSlotSentinel("wdf!WdfControlDeviceInitSetShutdownNotification", (PVOID)&h_WdfControlDeviceInitSetShutdownNotification);
    S[WdfControlFinishInitializingTableIndex] = AllocSlotSentinel("wdf!WdfControlFinishInitializing", (PVOID)&h_WdfControlFinishInitializing);

    S[WdfDeviceCreateTableIndex] = AllocSlotSentinel("wdf!WdfDeviceCreate", (PVOID)&h_WdfDeviceCreate);
    S[WdfDeviceCreateDeviceInterfaceTableIndex] = AllocSlotSentinel("wdf!WdfDeviceCreateDeviceInterface", (PVOID)&h_WdfDeviceCreateDeviceInterface);
    S[WdfDeviceCreateSymbolicLinkTableIndex] = AllocSlotSentinel("wdf!WdfDeviceCreateSymbolicLink", (PVOID)&h_WdfDeviceCreateSymbolicLink);
    S[WdfDeviceInitSetIoTypeTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetIoType", (PVOID)&h_WdfDeviceInitSetIoType);
    S[WdfDeviceInitSetPnpPowerEventCallbacksTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetPnpPowerEventCallbacks", (PVOID)&h_WdfDeviceInitSetPnpPowerEventCallbacks);
    S[WdfDeviceInitSetFileObjectConfigTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetFileObjectConfig", (PVOID)&h_WdfDeviceInitSetFileObjectConfig);
    S[WdfDeviceInitSetDeviceClassTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetDeviceClass", (PVOID)&h_WdfDeviceInitSetDeviceClass);
    S[WdfDeviceInitSetCharacteristicsTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetCharacteristics", (PVOID)&h_WdfDeviceInitSetCharacteristics);
    S[WdfDeviceInitSetExclusiveTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetExclusive", (PVOID)&h_WdfDeviceInitSetExclusive);
    S[WdfDeviceInitSetDeviceTypeTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitSetDeviceType", (PVOID)&h_WdfDeviceInitSetDeviceType);
    S[WdfDeviceInitAssignNameTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitAssignName", (PVOID)&h_WdfDeviceInitAssignName);
    S[WdfDeviceInitAssignSDDLStringTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitAssignSDDLString", (PVOID)&h_WdfDeviceInitAssignSDDLString);
    S[WdfDeviceInitFreeTableIndex] = AllocSlotSentinel("wdf!WdfDeviceInitFree", (PVOID)&h_WdfDeviceInitFree);
    S[WdfDeviceWdmGetDeviceObjectTableIndex] = AllocSlotSentinel("wdf!WdfDeviceWdmGetDeviceObject", (PVOID)&h_WdfDeviceWdmGetDeviceObject);
    S[WdfDeviceWdmGetAttachedDeviceTableIndex] = AllocSlotSentinel("wdf!WdfDeviceWdmGetAttachedDevice", (PVOID)&h_WdfDeviceWdmGetAttachedDevice);
    S[WdfWdmDeviceGetWdfDeviceHandleTableIndex] = AllocSlotSentinel("wdf!WdfWdmDeviceGetWdfDeviceHandle", (PVOID)&h_WdfWdmDeviceGetWdfDeviceHandle);
    S[WdfDeviceGetDriverTableIndex] = AllocSlotSentinel("wdf!WdfDeviceGetDriver", (PVOID)&h_WdfDeviceGetDriver);
    S[WdfDeviceGetIoTargetTableIndex] = AllocSlotSentinel("wdf!WdfDeviceGetIoTarget", (PVOID)&h_WdfDeviceGetIoTarget);
    S[WdfDeviceOpenRegistryKeyTableIndex] = AllocSlotSentinel("wdf!WdfDeviceOpenRegistryKey", (PVOID)&h_WdfDeviceOpenRegistryKey);
    S[WdfDeviceSetStaticStopRemoveTableIndex] = AllocSlotSentinel("wdf!WdfDeviceSetStaticStopRemove", (PVOID)&h_WdfDeviceSetStaticStopRemove);
    S[WdfDeviceSetPnpCapabilitiesTableIndex] = AllocSlotSentinel("wdf!WdfDeviceSetPnpCapabilities", (PVOID)&h_WdfDeviceSetPnpCapabilities);
    S[WdfDeviceSetPowerCapabilitiesTableIndex] = AllocSlotSentinel("wdf!WdfDeviceSetPowerCapabilities", (PVOID)&h_WdfDeviceSetPowerCapabilities);
    S[WdfDeviceAssignS0IdleSettingsTableIndex] = AllocSlotSentinel("wdf!WdfDeviceAssignS0IdleSettings", (PVOID)&h_WdfDeviceAssignS0IdleSettings);
    S[WdfDeviceAssignSxWakeSettingsTableIndex] = AllocSlotSentinel("wdf!WdfDeviceAssignSxWakeSettings", (PVOID)&h_WdfDeviceAssignSxWakeSettings);
    S[WdfFdoInitWdmGetPhysicalDeviceTableIndex] = AllocSlotSentinel("wdf!WdfFdoInitWdmGetPhysicalDevice", (PVOID)&h_WdfFdoInitWdmGetPhysicalDevice);
    S[WdfFdoInitQueryPropertyTableIndex] = AllocSlotSentinel("wdf!WdfFdoInitQueryProperty", (PVOID)&h_WdfFdoInitQueryProperty);
    S[WdfDeviceGetFileObjectTableIndex] = AllocSlotSentinel("wdf!WdfDeviceGetFileObject", (PVOID)&h_WdfDeviceGetFileObject);
    S[WdfFileObjectGetDeviceTableIndex] = AllocSlotSentinel("wdf!WdfFileObjectGetDevice", (PVOID)&h_WdfFileObjectGetDevice);
    S[WdfFileObjectWdmGetFileObjectTableIndex] = AllocSlotSentinel("wdf!WdfFileObjectWdmGetFileObject", (PVOID)&h_WdfFileObjectWdmGetFileObject);
}

} // namespace WdfInternal

NTSTATUS WdfLoader::FireWdfDeviceAdd(uint64_t DriverObjUc, uint64_t PdoObjUc) {
    uint64_t DrvHandle = WdfInternal::FindDriverHandleForObject(0, DriverObjUc);
    if (!DrvHandle) return kStatusNoSuchDevice;

    uint64_t BindGlobals = 0, EvtAdd = 0;
    WdfInternal::AccessObjectConst(DrvHandle, [&](const WdfInternal::WdfObjectRecord& Rec) {
        BindGlobals = Rec.BindGlobals;
        EvtAdd = Rec.EvtDriverDeviceAdd;
    });
    if (!EvtAdd) return kStatusNoSuchDevice;

    uint64_t DevInit = WdfInternal::CreateDeviceInitObj(BindGlobals, DrvHandle, PdoObjUc, false, L"");
    if (!DevInit) return kStatusInsufficientResources;

    uint64_t RetRax = 0;
    // Invoked strictly outside all mutexes.
    bool Ok = UnicornEmu::InvokeGuestFunction(EvtAdd, DrvHandle, DevInit, 0, 0, 2, &RetRax, 0);
    if (!Ok) return (NTSTATUS)0xC0000001L;
    NTSTATUS AddSt = (NTSTATUS)(uint32_t)RetRax;
    if (AddSt >= 0) {
        std::vector<WdfInternal::PnpStartItem> ToStart;
        WdfInternal::ClaimUnstartedNonControlDevices(DrvHandle, ToStart);
        // Invoked strictly outside all mutexes in KMDF order: PrepareHardware then D0Entry.
        for (const auto& Item : ToStart) {
            if (Item.EvtPrepareHardware) {
                UnicornEmu::InvokeGuestFunction(Item.EvtPrepareHardware, Item.DevHandle, 0, 0, 0, 3, nullptr, 0);
            }
            if (Item.EvtD0Entry) {
                UnicornEmu::InvokeGuestFunction(Item.EvtD0Entry, Item.DevHandle, kWdfPowerDeviceD3Final, 0, 0, 2, nullptr, 0);
            }
        }
    }
    return AddSt;
}
