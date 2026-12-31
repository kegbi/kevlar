#include "include/common.h"
#include "ob_object.h"
#include "api/nt/nt_file.h"
#include "api/nt/nt_memory.h"
#include "api/ps/ps_process.h"
#include "api/ps/se_security_ops.h"
#include "api/io/io_device.h"
#include "api/ob/ob_directory.h"
#include "core/registry/virtual_fs.h"
#include "host/config/kevlar_telemetry.h"
#include <unordered_map>
#include <vector>

namespace {
std::mutex gHandleObjLock;
std::unordered_map<uintptr_t, uint64_t> gHandleToGuestObj;
std::unordered_map<uint64_t, uintptr_t> gGuestObjToHandle;

bool DoesObOpMatchTypeLocal(uint64_t OpTypePtrUc, uint64_t TargetTypeUc) {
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

uint64_t InferGuestObjectTypeUc(uint64_t ObjectUc, uint64_t HintTypeUc) {
    if (HintTypeUc) {
        if (DoesObOpMatchTypeLocal(HintTypeUc, (uint64_t)PsProcessType)) return (uint64_t)PsProcessType;
        if (DoesObOpMatchTypeLocal(HintTypeUc, (uint64_t)PsThreadType)) return (uint64_t)PsThreadType;
        return HintTypeUc;
    }
    if (IsSyntheticProcessAddress(ObjectUc)) return (uint64_t)PsProcessType;
    if (IsSyntheticThreadAddress(ObjectUc)) return (uint64_t)PsThreadType;
    return 0;
}
}

void ObUnregisterClosedHandle(HANDLE Handle) {
    if (!Handle) return;
    {
        std::lock_guard<std::mutex> G(gHandleObjLock);
        auto It = gHandleToGuestObj.find((uintptr_t)Handle);
        if (It != gHandleToGuestObj.end()) {
            gGuestObjToHandle.erase(It->second);
            gHandleToGuestObj.erase(It);
        }
    }
    ObCallbackManager::EraseHandleGrantedAccess(Handle);
}

static void ClearObjHeaderPermanentFlagUc(uint64_t GuestObjUc) {
    if (GuestObjUc < 0x30ULL) return;
    auto* BodyHost = (uint8_t*)UnicornMem::UcToHost(GuestObjUc);
    auto* HdrHost = (uint8_t*)UnicornMem::UcToHost(GuestObjUc - 0x30ULL);
    if (BodyHost && HdrHost && HdrHost + 0x30 == BodyHost) {
        HdrHost[0x1B] &= (uint8_t)~0x10u; // Clear OB_FLAG_PERMANENT_OBJECT
    }
}

void ObClearPermanentFlagForHandle(HANDLE Handle) {
    if (!Handle) return;
    uint64_t GuestObjUc = 0;
    {
        std::lock_guard<std::mutex> G(gHandleObjLock);
        auto It = gHandleToGuestObj.find((uintptr_t)Handle);
        if (It != gHandleToGuestObj.end()) {
            GuestObjUc = It->second;
        }
    }
    if (GuestObjUc) {
        ClearObjHeaderPermanentFlagUc(GuestObjUc);
    }
}

bool ObIsWrappedObjectPermanent(HANDLE Handle) {
    if (!Handle) return false;
    uint64_t GuestObjUc = 0;
    {
        std::lock_guard<std::mutex> G(gHandleObjLock);
        auto It = gHandleToGuestObj.find((uintptr_t)Handle);
        if (It != gHandleToGuestObj.end()) {
            GuestObjUc = It->second;
        }
    }
    if (GuestObjUc < 0x30ULL) return false;
    const auto* BodyHost = (const uint8_t*)UnicornMem::UcToHost(GuestObjUc);
    const auto* HdrHost = (const uint8_t*)UnicornMem::UcToHost(GuestObjUc - 0x30ULL);
    return BodyHost && HdrHost && HdrHost + 0x30 == BodyHost && (HdrHost[0x1B] & 0x10u) != 0;
}

bool ObLookupHandleForGuestObject(uint64_t GuestObjUc, HANDLE& OutHandle) {
    OutHandle = nullptr;
    if (!GuestObjUc) return false;
    std::lock_guard<std::mutex> G(gHandleObjLock);
    auto It = gGuestObjToHandle.find(GuestObjUc);
    if (It == gGuestObjToHandle.end()) return false;
    OutHandle = (HANDLE)It->second;
    return true;
}

void h_ObMakeTemporaryObject(PVOID Object) {
    if (!Object) return;
    const uint64_t ObjUc = (uint64_t)(uintptr_t)Object;
    ClearObjHeaderPermanentFlagUc(ObjUc);
    HANDLE AssocHandle = nullptr;
    if (!ObLookupHandleForGuestObject(ObjUc, AssocHandle)) {
        AssocHandle = SectionHandleManager::ResolveSectionObjectToHandle(ObjUc);
    }
    if (!AssocHandle) {
        if (uintptr_t Mapped = HandleManager::GetHandle((uintptr_t)ObjUc)) {
            AssocHandle = (HANDLE)Mapped;
        }
    }
    SectionHandleManager::MakeSectionTemporary(AssocHandle ? AssocHandle : (HANDLE)ObjUc);
    ObjectDirectoryManager::MakeEventTemporary(ObjUc);
    if (AssocHandle) {
        ObjectDirectoryManager::MakeEventTemporary((uint64_t)(uintptr_t)AssocHandle);
        ObjectDirectoryManager::MakeDirectoryTemporary(AssocHandle);
    }
    Logger::Log("{CYN}\tObMakeTemporaryObject: obj=%p handle=%p{RESET}\n", Object, AssocHandle);
}

BOOLEAN h_ObIsKernelHandle(HANDLE Handle) {
    const uint64_t H = (uint64_t)(uintptr_t)Handle;
    if (H == 0 || H == (uint64_t)-1 || H == (uint64_t)-2) return FALSE;
    return ((H & 0xFFFFFFFF80000000ULL) == 0xFFFFFFFF80000000ULL || (H & 0x8000000000000000ULL) != 0) ? TRUE : FALSE;
}

uint64_t h_ObfDereferenceObject(PVOID obj) {
    IoDereferenceDeviceIfValid((uint64_t)obj);
    IoDereferenceControllerIfValid((uint64_t)obj);
    IoWmiCloseBlockIfTracked((uint64_t)obj);
    return 0;
}

LONG_PTR h_ObfReferenceObject(PVOID Object) {
    if (!Object)
        return -1;
    IoReferenceDeviceIfValid((uint64_t)Object);
    IoReferenceControllerIfValid((uint64_t)Object);
    if (IsSyntheticProcessAddress((uint64_t)Object)) {
        Logger::Log("{GRY}\tIncreasing ref by 1{RESET}\n");
        return (LONG_PTR)Object;
    }
    if (UnicornMem::UcToHost((uint64_t)Object) != nullptr) {
        Logger::Log("{GRY}\tObfReferenceObject: obj=%p -> ref=1{RESET}\n", Object);
        return (LONG_PTR)1;
    }
    Logger::Log("{RED}\tFailed - {RESET}");
    Logger::Log("{RED}%llx{RESET}\n", Object);
    return 0;
}

NTSTATUS h_ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType,
    uint64_t AccessMode, PHANDLE Handle) {
    (void)PassedAccessState; (void)AccessMode;
    if (!Handle || !Object)
        return STATUS_INVALID_PARAMETER;
    auto HostHandle = UcPtr(Handle);
    if (!HostHandle)
        return STATUS_INVALID_PARAMETER;
    uint64_t ObjUc = (uint64_t)Object;
    uint64_t ResolvedTypeUc = InferGuestObjectTypeUc(ObjUc, ObjectType);
    ACCESS_MASK EffectiveAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
    if (ResolvedTypeUc) {
        EffectiveAccess = ObCallbackManager::DispatchHandleCallbacks(
            1u /*OB_OPERATION_HANDLE_CREATE*/,
            (HandleAttributes & 0x200u) != 0,
            ObjUc,
            ResolvedTypeUc,
            EffectiveAccess,
            ProcessVmManager::GetCurrentProcessSpaceUc(),
            ProcessVmManager::GetCurrentProcessSpaceUc(),
            STATUS_SUCCESS);
    }
    HANDLE OutH = AllocateUniqueSyntheticHandleForObject(Object, HandleAttributes);
    if (!OutH) {
        uint64_t KernelFlag = (HandleAttributes & 0x200) ? 0x8000000000000000ULL : 0ULL;
        OutH = (HANDLE)(KernelFlag | 0x180ULL);
    }
    ObCallbackManager::RecordHandleGrantedAccess(OutH, EffectiveAccess, HandleAttributes);
    *HostHandle = OutH;
    Logger::Log("{CYN}\tObOpenObjectByPointer: obj=%p attrs=0x%x granted=0x%x -> handle=%p{RESET}\n",
        Object, HandleAttributes, (uint32_t)EffectiveAccess, OutH);
    return STATUS_SUCCESS;
}

template <typename UsT>
static std::wstring ResolveGuestUnicodeString(const UsT& Us) {
    if (!Us.Buffer || Us.Length < sizeof(wchar_t)) return {};
    const auto* HostW = (const wchar_t*)UnicornMem::UcToHost((uint64_t)Us.Buffer);
    if (!HostW) return {};
    return std::wstring(HostW, Us.Length / sizeof(wchar_t));
}

NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength) {
    auto HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    if (!Object) {
        if (HostRetLen) *HostRetLen = 0;
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t ObjVal = (uint64_t)Object;
    uintptr_t OrigHandleVal = 0;
    {
        std::lock_guard<std::mutex> G(gHandleObjLock);
        auto It = gGuestObjToHandle.find(ObjVal);
        if (It != gGuestObjToHandle.end()) OrigHandleVal = It->second;
    }
    const HANDLE AsHandle = (HANDLE)(OrigHandleVal ? OrigHandleVal : (uintptr_t)ObjVal);

    std::wstring ResolvedName, DummyDos;
    if (ObjectDirectoryManager::LookupNamedObjectPath(ObjVal, ResolvedName, DummyDos) && !ResolvedName.empty()) {
        // Matched direct guest object path
    } else if (ObjectDirectoryManager::LookupEventNameByHandleOrUc(ObjVal, ResolvedName) ||
               (OrigHandleVal && ObjectDirectoryManager::LookupEventNameByHandleOrUc(OrigHandleVal, ResolvedName))) {
        // Matched named event
    } else if (SectionHandleManager::LookupSectionName((HANDLE)(uintptr_t)ObjVal, ResolvedName) ||
               (OrigHandleVal && SectionHandleManager::LookupSectionName(AsHandle, ResolvedName))) {
        // Matched named section
    } else if (ObjectDirectoryManager::IsDirectoryHandle(AsHandle)) {
        ResolvedName = ObjectDirectoryManager::GetDirectoryPath(AsHandle);
    } else if (VRegHandleManager::IsVRegHandle(AsHandle)) {
        ResolvedName = VirtualReg::LocalRegPathToNtPath(VRegHandleManager::GetPath(AsHandle));
    } else {
        std::wstring TrackedReg = VRegHandleManager::GetTrackedHostPath(AsHandle);
        if (!TrackedReg.empty()) {
            ResolvedName = VirtualReg::LocalRegPathToNtPath(TrackedReg);
        }
    }

    if (ResolvedName.empty()) {
        uint64_t DevUc = 0, FoUc = 0;
        if (DeviceTracker::LookupGuestDeviceHandle(AsHandle, DevUc, FoUc) && DevUc) {
            std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
            for (const auto& Dev : DeviceTracker::Devices) {
                if (Dev.UcAddr == DevUc && !Dev.DeviceName.empty()) {
                    ResolvedName = Dev.DeviceName;
                    break;
                }
            }
        }
    }

    if (ResolvedName.empty() && !IsSyntheticProcessAddress(ObjVal) && !IsSyntheticThreadAddress(ObjVal)) {
        if (const auto* HostBytes = (const uint8_t*)UnicornMem::UcToHost(ObjVal)) {
            const int16_t Type = ReadLe<int16_t>(HostBytes + 0);
            const uint16_t Size = ReadLe<uint16_t>(HostBytes + 2);
            if (ObjVal == DRIVER_OBJ_BASE_UC || (Type == 4 && Size >= sizeof(_DRIVER_OBJECT))) {
                const auto* Drv = (const _DRIVER_OBJECT*)HostBytes;
                ResolvedName = ResolveGuestUnicodeString(Drv->DriverName);
            } else if (Type == 3 && Size >= sizeof(_DEVICE_OBJECT)) {
                std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
                for (const auto& Dev : DeviceTracker::Devices) {
                    if (Dev.UcAddr == ObjVal && !Dev.DeviceName.empty()) {
                        ResolvedName = Dev.DeviceName;
                        break;
                    }
                }
            } else if (Type == 5 && Size >= 0x80) {
                const auto* Fo = (const _FILE_OBJECT*)HostBytes;
                std::wstring DevPrefix;
                if (Fo->DeviceObject) {
                    uint64_t FoDevUc = (uint64_t)Fo->DeviceObject;
                    ObjectDirectoryManager::LookupNamedObjectPath(FoDevUc, DevPrefix, DummyDos);
                    if (DevPrefix.empty()) {
                        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
                        for (const auto& Dev : DeviceTracker::Devices) {
                            if (Dev.UcAddr == FoDevUc && !Dev.DeviceName.empty()) {
                                DevPrefix = Dev.DeviceName;
                                break;
                            }
                        }
                    }
                }
                std::wstring RelFile = ResolveGuestUnicodeString(Fo->FileName);
                if (!RelFile.empty()) {
                    if (DevPrefix.empty()) DevPrefix = L"\\Device\\HarddiskVolume3";
                    if (RelFile[0] != L'\\') ResolvedName = DevPrefix + L"\\" + RelFile;
                    else ResolvedName = DevPrefix + RelFile;
                } else {
                    ResolvedName = DevPrefix;
                }
            }
        } else if (OrigHandleVal != 0 && OrigHandleVal < 0x10000000ULL) {
            wchar_t FinalBuf[520] = {};
            DWORD Len = GetFinalPathNameByHandleW(VirtualFs::ResolveVfsHandle((HANDLE)OrigHandleVal), FinalBuf, 512, 0);
            if (Len > 0 && Len < 512) {
                std::wstring DosP(FinalBuf, Len);
                if (DosP.rfind(L"\\\\?\\", 0) == 0) DosP = DosP.substr(4);
                if (DosP.size() >= 2 && DosP[1] == L':')
                    ResolvedName = L"\\Device\\HarddiskVolume3" + DosP.substr(2);
            }
        }
    }

    if (ResolvedName.empty()) {
        // Unnamed object (e.g., _EPROCESS, _ETHREAD, unnamed _DEVICE_OBJECT, anonymous _KEVENT)
        const ULONG RequiredUnnamed = (ULONG)sizeof(UNICODE_STRING);
        if (HostRetLen) *HostRetLen = RequiredUnnamed;
        if (Length < RequiredUnnamed || !ObjectNameInfo)
            return (NTSTATUS)0xC0000004L;
        auto* HostInfo = (uint8_t*)UcPtr(ObjectNameInfo);
        if (!HostInfo) return STATUS_INVALID_PARAMETER;
        memset(HostInfo, 0, RequiredUnnamed);
        return STATUS_SUCCESS;
    }

    const USHORT ByteLen = (USHORT)(ResolvedName.size() * sizeof(wchar_t));
    const ULONG RequiredSize = (ULONG)(sizeof(UNICODE_STRING) + ByteLen + sizeof(wchar_t));
    if (HostRetLen) *HostRetLen = RequiredSize;
    if (Length < RequiredSize || !ObjectNameInfo)
        return (NTSTATUS)0xC0000004L;

    auto* HostInfo = (uint8_t*)UcPtr(ObjectNameInfo);
    if (!HostInfo) return STATUS_INVALID_PARAMETER;
    memset(HostInfo, 0, RequiredSize);
    auto* Us = (UNICODE_STRING*)HostInfo;
    Us->Length = ByteLen;
    Us->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
    Us->Buffer = (PWSTR)((uint64_t)ObjectNameInfo + sizeof(UNICODE_STRING));
    memcpy(HostInfo + sizeof(UNICODE_STRING), ResolvedName.c_str(), ByteLen + sizeof(wchar_t));
    return STATUS_SUCCESS;
}

NTSTATUS h_ObReferenceObjectByHandle(HANDLE handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object,
    void* HandleInformation) {
    (void)DesiredAccess; (void)AccessMode;
    if (!Object) return STATUS_INVALID_PARAMETER;
    auto HostObject = UcPtr(Object);
    if (!HostObject) return STATUS_INVALID_PARAMETER;

    if (!handle) {
        *HostObject = nullptr;
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    }

    if (HandleInformation) {
        struct KevlarObjHandleInfo { ULONG HandleAttributes; ACCESS_MASK GrantedAccess; };
        if (auto* HostHi = (KevlarObjHandleInfo*)UcPtr((uint8_t*)HandleInformation)) {
            ACCESS_MASK StoredGranted = 0;
            ULONG StoredAttrs = 0;
            if (ObCallbackManager::LookupHandleGrantedAccess(handle, StoredGranted, StoredAttrs)) {
                HostHi->HandleAttributes = StoredAttrs;
                HostHi->GrantedAccess = StoredGranted;
            } else {
                HostHi->HandleAttributes = 0;
                HostHi->GrantedAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
            }
        }
    }

    if (handle == (HANDLE)-1) {
        if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsProcessType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)EPROCESS_BASE_UC;
        return STATUS_SUCCESS;
    }
    if (handle == (HANDLE)-2) {
        if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)UnicornThread::GetCurrentEthreadUc();
        return STATUS_SUCCESS;
    }

    uint64_t SynthThrUc = 0, SynthTid = 0;
    if (LookupSyntheticThreadByHandle(handle, SynthThrUc, SynthTid)) {
        if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)SynthThrUc;
        return STATUS_SUCCESS;
    }

    uint64_t SynthProc = LookupSyntheticProcessByHandle(handle);
    if (SynthProc) {
        if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsProcessType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024;
        }
        *HostObject = (PVOID)SynthProc;
        return STATUS_SUCCESS;
    }

    if (handle == (HANDLE)0x8000000000000110ULL || handle == (HANDLE)0x110 || handle == (HANDLE)4 || handle == (HANDLE)8) {
        if (handle == (HANDLE)4) {
            if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsProcessType)) {
                *HostObject = nullptr;
                return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
            }
            *HostObject = (PVOID)EPROCESS_BASE_UC;
            return STATUS_SUCCESS;
        }
        if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)ETHREAD_BASE_UC;
        return STATUS_SUCCESS;
    }

    {
        const uintptr_t RawThrKey = (uintptr_t)handle;
        const uintptr_t UnmaskedThrKey = RawThrKey & ~(uintptr_t)0x8000000000000000ULL;
        _ETHREAD* FoundEth = nullptr;
        {
            std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
            auto It = Environment::ThreadManager::environment_threads.find(RawThrKey);
            if (It == Environment::ThreadManager::environment_threads.end())
                It = Environment::ThreadManager::environment_threads.find(UnmaskedThrKey);
            if (It != Environment::ThreadManager::environment_threads.end())
                FoundEth = It->second;
        }
        if (FoundEth) {
            if (ObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType)) {
                *HostObject = nullptr;
                return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
            }
            uint64_t UcThread = UnicornMem::HostToUc(FoundEth);
            *HostObject = (PVOID)(UcThread ? UcThread : ETHREAD_BASE_UC);
            return STATUS_SUCCESS;
        }
    }

    uint64_t GuestDevUc = 0, GuestFileObjUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(handle, GuestDevUc, GuestFileObjUc)) {
        if (ObjectType && IoFileObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)IoFileObjectType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)GuestFileObjUc;
        return STATUS_SUCCESS;
    }

    if (VRegHandleManager::IsVRegHandle(handle)) {
        if (ObjectType && CmKeyObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)CmKeyObjectType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
    }

    uint64_t SynthTokenUc = 0;
    if (SeSecurityOps::LookupSyntheticTokenHandle(handle, SynthTokenUc)) {
        if (ObjectType && SeTokenObjectType && !DoesObOpMatchType((uint64_t)ObjectType, SeTokenObjectType)) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)SynthTokenUc;
        return STATUS_SUCCESS;
    }

    if (uintptr_t ExistingKernObj = HandleManager::GetKernelObject((uintptr_t)handle)) {
        if (ObjectType &&
            (DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType) ||
             DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsProcessType))) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
        *HostObject = (PVOID)ExistingKernObj;
        return STATUS_SUCCESS;
    }

    if (ObjectType && DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)PsThreadType)) {
        *HostObject = nullptr;
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    }

    const bool IsSecHandle = SectionHandleManager::IsSectionHandle(handle);
    if (IsSecHandle && ObjectType) {
        const uint64_t OtUc = (uint64_t)ObjectType;
        if (DoesObOpMatchType(OtUc, (uint64_t)PsProcessType) ||
            DoesObOpMatchType(OtUc, (uint64_t)PsThreadType) ||
            (IoFileObjectType && DoesObOpMatchType(OtUc, (uint64_t)IoFileObjectType)) ||
            (CmKeyObjectType && DoesObOpMatchType(OtUc, (uint64_t)CmKeyObjectType)) ||
            (SeTokenObjectType && DoesObOpMatchType(OtUc, SeTokenObjectType))) {
            *HostObject = nullptr;
            return (NTSTATUS)0xC0000024; // STATUS_OBJECT_TYPE_MISMATCH
        }
    }

    // Wrap Win32 event/file/section handles into a guest-backed object mapped in HandleManager
    // Compute permanence before acquiring gHandleObjLock to preserve leaf lock ordering.
    const bool IsPermanentObj =
        (IsSecHandle && SectionHandleManager::IsSectionPermanent(handle)) ||
        ObjectDirectoryManager::IsPermanentEvent((uint64_t)(uintptr_t)handle) ||
        ObjectDirectoryManager::IsPermanentDirectory(handle);
    std::wstring FileNtPath;
    HANDLE DiskHandle = VirtualFs::ResolveVfsHandle(handle);
    if (!IsSecHandle && (uintptr_t)DiskHandle > 0 && (uintptr_t)DiskHandle < 0x10000000ULL && GetFileType(DiskHandle) == FILE_TYPE_DISK) {
        wchar_t FinalBuf[520] = {};
        DWORD Len = GetFinalPathNameByHandleW(DiskHandle, FinalBuf, 512, 0);
        if (Len > 0 && Len < 512) {
            std::wstring DosP(FinalBuf, Len);
            if (DosP.rfind(L"\\\\?\\", 0) == 0) DosP = DosP.substr(4);
            FileNtPath = (DosP.size() >= 2 && DosP[1] == L':') ? (L"\\Device\\HarddiskVolume3" + DosP.substr(2)) : DosP;
        }
    }
    {
        std::lock_guard<std::mutex> G(gHandleObjLock);
        auto It = gHandleToGuestObj.find((uintptr_t)handle);
        if (It != gHandleToGuestObj.end()) {
            *HostObject = (PVOID)It->second;
            return STATUS_SUCCESS;
        }
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        static uint8_t sObHeaderCookie = 0;
        static bool sObCookieInit = false;
        if (!sObCookieInit) {
            sObCookieInit = true;
            for (const auto& Mod : UnicornEmu::MappedSysMods) {
                if (_stricmp(Mod.Name.c_str(), "ntoskrnl.exe") != 0 || !Mod.Pe) continue;
                const uint64_t Rva = Mod.Pe->GetExport(std::string("ObGetObjectType"));
                const auto* NtosHost = (const uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
                if (!Rva || !NtosHost || Rva + 0x30ULL > Mod.Size) break;
                for (uint64_t Off = 0; Off + 7ULL <= 0x30ULL; ++Off) {
                    const uint8_t* P = NtosHost + Rva + Off;
                    if (P[0] == 0x0Fu && P[1] == 0xB6u && P[2] == 0x0Du) {
                        const int32_t Disp = ReadLe<int32_t>(P + 3);
                        const int64_t Target = (int64_t)(Rva + Off + 7ULL) + (int64_t)Disp;
                        if (Target > 0 && (uint64_t)Target < Mod.Size) {
                            sObHeaderCookie = NtosHost[Target];
                        }
                        break;
                    }
                }
                break;
            }
        }
        const size_t NameBytes = FileNtPath.empty() ? 0 : ((FileNtPath.size() + 1) * sizeof(wchar_t));
        const size_t AllocSz = 0x200 + NameBytes;
        uint64_t AllocBaseUc = UnicornMem::AllocateVariable(Uc, AllocSz, "ReferencedHandleObj");
        if (AllocBaseUc) {
            const uint64_t HeaderUc = AllocBaseUc + 0x50ULL;
            const uint64_t GuestObjUc = AllocBaseUc + 0x80ULL;
            if (auto* AllocHost = (uint8_t*)UnicornMem::UcToHost(AllocBaseUc)) {
                memset(AllocHost, 0, AllocSz);
                // Populate Win10/11 _OBJECT_HEADER immediately preceding the object body at GuestObjUc - 0x30.
                uint8_t* ObjHdr = AllocHost + 0x50;
                const uint64_t PtrCount = 2ULL;
                const uint64_t HandleCount = 1ULL;
                const uint8_t RawTypeIdx = SectionHandleManager::IsSectionHandle(handle) ? 0x20u : 0x10u;
                const uint8_t EncodedTypeIdx = (uint8_t)(((HeaderUc >> 8) & 0xFFu) ^ sObHeaderCookie ^ RawTypeIdx);
                memcpy(ObjHdr + 0x00, &PtrCount, sizeof(PtrCount));
                memcpy(ObjHdr + 0x08, &HandleCount, sizeof(HandleCount));
                ObjHdr[0x18] = EncodedTypeIdx;
                ObjHdr[0x1B] = IsPermanentObj ? 0x12u : 0x02u; // OB_FLAG_KERNEL_OBJECT | optional OB_FLAG_PERMANENT_OBJECT
                if (!FileNtPath.empty()) {
                    auto* Fo = (_FILE_OBJECT*)(AllocHost + 0x80);
                    Fo->Type = 5;
                    Fo->Size = (SHORT)sizeof(_FILE_OBJECT);
                    memcpy(AllocHost + 0x200, FileNtPath.c_str(), NameBytes);
                    Fo->FileName.Buffer = (PWSTR)(AllocBaseUc + 0x200ULL);
                    Fo->FileName.Length = (USHORT)(FileNtPath.size() * sizeof(wchar_t));
                    Fo->FileName.MaximumLength = (USHORT)NameBytes;
                } else {
                    auto* Hdr = (_DISPATCHER_HEADER*)(AllocHost + 0x80);
                    Hdr->Type = 0;
                    uint64_t Wlh = GuestObjUc + offsetof(_DISPATCHER_HEADER, WaitListHead);
                    Hdr->WaitListHead.Flink = (PLIST_ENTRY)Wlh;
                    Hdr->WaitListHead.Blink = (PLIST_ENTRY)Wlh;
                }
            }
            HandleManager::SetMap((uintptr_t)GuestObjUc, (uintptr_t)handle);
            if (SectionHandleManager::IsSectionHandle(handle)) {
                SectionHandleManager::RegisterSectionObject(GuestObjUc, handle);
            }
            gHandleToGuestObj[(uintptr_t)handle] = GuestObjUc;
            gGuestObjToHandle[GuestObjUc] = (uintptr_t)handle;
            *HostObject = (PVOID)GuestObjUc;
            return STATUS_SUCCESS;
        }
    }

    *HostObject = (PVOID)handle;
    return STATUS_SUCCESS;
}

NTSTATUS h_ObGetObjectSecurity(PVOID Object, PVOID* SecurityDescriptor, PBOOLEAN MemoryAllocated) {
    (void)Object;
    if (!SecurityDescriptor || !MemoryAllocated) return STATUS_INVALID_PARAMETER;
    auto* HostSdOut = UcPtr(SecurityDescriptor);
    auto* HostAllocOut = UcPtr(MemoryAllocated);
    if (!HostSdOut || !HostAllocOut) return STATUS_INVALID_PARAMETER;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    // Allocate a valid self-relative SECURITY_DESCRIPTOR (20-byte header, Control = SE_SELF_RELATIVE | SE_DACL_PRESENT, Dacl = NULL)
    uint64_t SdUc = UnicornMem::AllocatePoolWithTag(Uc, 0x40, 'SdOb');
    if (!SdUc) {
        *HostSdOut = nullptr;
        *HostAllocOut = FALSE;
        return (NTSTATUS)0xC000009A;
    }
    if (auto* SdBytes = (uint8_t*)UnicornMem::UcToHost(SdUc)) {
        memset(SdBytes, 0, 0x40);
        SdBytes[0] = 1; // SECURITY_DESCRIPTOR_REVISION
        WriteLe<uint16_t>(SdBytes + 2, static_cast<uint16_t>(0x8004u)); // SE_SELF_RELATIVE | SE_DACL_PRESENT (NULL DACL = allow all)
    }
    *HostSdOut = (PVOID)SdUc;
    *HostAllocOut = TRUE;
    return STATUS_SUCCESS;
}

void h_ObReleaseObjectSecurity(PVOID SecurityDescriptor, BOOLEAN MemoryAllocated) {
    if (MemoryAllocated && SecurityDescriptor && UnicornMem::IsTracked((uint64_t)SecurityDescriptor)) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)SecurityDescriptor);
    }
}

NTSTATUS h_ObSetSecurityObjectByPointer(PVOID Object, ULONG SecurityInformation, PVOID SecurityDescriptor) {
    Logger::Log("{GRY}\tObSetSecurityObjectByPointer: obj=%p info=0x%x sd=%p{RESET}\n",
        Object, SecurityInformation, SecurityDescriptor);
    if (!Object || !SecurityDescriptor) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtSetSecurityObject(HANDLE Handle, ULONG SecurityInformation, PVOID SecurityDescriptor) {
    Logger::Log("{GRY}\tNtSetSecurityObject: handle=%p info=0x%x sd=%p{RESET}\n",
        Handle, SecurityInformation, SecurityDescriptor);
    if (!Handle || !SecurityDescriptor) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID Object) {
    IoDereferenceDeviceIfValid((uint64_t)Object);
    IoWmiCloseBlockIfTracked((uint64_t)Object);
    return 0;
}

void h_ObDereferenceObjectWithTag(PVOID Object, ULONG Tag) {
    (void)Tag;
    IoDereferenceDeviceIfValid((uint64_t)Object);
    IoWmiCloseBlockIfTracked((uint64_t)Object);
}

NTSTATUS h_ObOpenObjectByName(
    OBJECT_ATTRIBUTES* ObjectAttributes,
    void* ObjectType,
    uint8_t AccessMode,
    void* AccessState,
    ACCESS_MASK DesiredAccess,
    void* ParseContext,
    PHANDLE Handle)
{
    (void)ObjectType; (void)AccessState; (void)ParseContext;
    auto HostHandle = Handle ? UcPtr(Handle) : nullptr;
    if (!HostHandle)
        return STATUS_INVALID_PARAMETER;
    OBJECT_ATTRIBUTES LocalOa;
    UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    std::wstring RootedPath;
    NTSTATUS RootSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, RootedPath, nullptr);
    if (RootSt < 0) return RootSt;
    if (!RootedPath.empty()) {
        LocalName.Buffer = (PWSTR)RootedPath.c_str();
        LocalName.Length = (USHORT)(RootedPath.size() * sizeof(wchar_t));
        LocalName.MaximumLength = (USHORT)(LocalName.Length + sizeof(wchar_t));
        LocalOa.ObjectName = &LocalName;
    }

    const wchar_t* NameStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;

    Logger::Log("{CYN}\tObOpenObjectByName: %ls access=%08x mode=%u{RESET}\n",
        NameStr ? NameStr : L"(null)",
        DesiredAccess, (unsigned)AccessMode);

    if (!NameStr || !NameStr[0])
        return (NTSTATUS)0xC0000033L;

    if (DeviceTracker::FindByName(NameStr) != 0) {
        return DeviceTracker::OpenGuestDeviceHandle(NameStr, *HostHandle, DesiredAccess);
    }

    HANDLE SecH = nullptr;
    NTSTATUS SecSt = SectionHandleManager::OpenNamedSection(NameStr, DesiredAccess, SecH);
    if (SecSt >= 0) {
        *HostHandle = SecH;
        return STATUS_SUCCESS;
    }
    if (SecSt == (NTSTATUS)0xC0000022L) {
        // Explicit write/extend access rejection on KnownDlls or non-guest section
        if (_wcsnicmp(NameStr, L"\\KnownDlls", 10) == 0 || _wcsnicmp(NameStr, L"\\BaseNamedObjects\\", 18) == 0) {
            return SecSt;
        }
    }

    bool VfsRejected = false;
    std::wstring LocalVfsPath = VirtualFs::NtPathToLocalW(NameStr, &VfsRejected);
    if (VfsRejected) {
        return (NTSTATUS)0xC0000039L; // STATUS_OBJECT_PATH_INVALID
    }
    if (!LocalVfsPath.empty() && VirtualFs::LocalExists(LocalVfsPath)) {
        HANDLE VfsH = VirtualFs::CreateLocalFile(
            LocalVfsPath, DesiredAccess, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 1, 0x20);
        if (VfsH != INVALID_HANDLE_VALUE) {
            HandleManager::RegisterOwnedHostHandle(VfsH);
            *HostHandle = VfsH;
            return STATUS_SUCCESS;
        }
    }

    constexpr ACCESS_MASK kHostMutationMask =
        GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA |
        DELETE | WRITE_DAC | WRITE_OWNER | 0x0002u /*SECTION_MAP_WRITE*/ | 0x0010u /*SECTION_EXTEND_SIZE*/;
    if ((DesiredAccess & kHostMutationMask) != 0) {
        Logger::Log("{YEL}\tObOpenObjectByName blocked write/mutation access 0x%08x on host object %ls{RESET}\n",
            (uint32_t)DesiredAccess, NameStr);
        return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
    }

    std::wstring RewrittenStorage;
    UNICODE_STRING RewrittenName = {};
    RewriteSystemRootPath(LocalOa, RewrittenName, RewrittenStorage);

    _IO_STATUS_BLOCK Isb = {};
    NTSTATUS Ret = __NtRoutine("NtOpenFile", HostHandle,
        DesiredAccess | SYNCHRONIZE, &LocalOa, &Isb,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        0x00000020);
    if (Ret >= 0 && HostHandle && *HostHandle) {
        HandleManager::RegisterOwnedHostHandle(*HostHandle);
    }

    Logger::Log("{GRY}\t-> %08x{RESET}\n", Ret);
    return Ret;
}

static NTSTATUS NTAPI h_SyntheticDriverDefaultDispatch(_DEVICE_OBJECT* DeviceObject, _IRP* Irp) {
    (void)DeviceObject;
    if (auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp)) {
        HostIrp->IoStatus.Status = STATUS_SUCCESS;
        HostIrp->IoStatus.Information = 0;
    }
    h_IofCompleteRequest(Irp, 0);
    return STATUS_SUCCESS;
}

NTSTATUS h_ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    void* AccessState,
    ACCESS_MASK DesiredAccess,
    void* ObjectType,
    uint8_t AccessMode,
    void* ParseContext,
    PVOID* Object)
{
    (void)Attributes; (void)AccessState; (void)ObjectType; (void)AccessMode; (void)ParseContext;
    auto HostName = ObjectName ? UcPtr(ObjectName) : nullptr;
    PWSTR Buf = (HostName && HostName->Buffer) ? UcPtr(HostName->Buffer) : nullptr;
    std::wstring NameStr = (Buf && HostName->Length > 0)
        ? std::wstring(Buf, HostName->Length / sizeof(wchar_t))
        : L"";
    auto HostObj = Object ? UcPtr(Object) : nullptr;
    if (HostObj) *HostObj = nullptr;

    Logger::Log("{CYN}\tObReferenceObjectByName: %ls access=%08x{RESET}\n",
        NameStr.empty() ? L"(null)" : NameStr.c_str(), DesiredAccess);

    if (NameStr.empty())
        return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID

    if (uint64_t DevUc = DeviceTracker::FindByName(NameStr)) {
        if (ObjectType && IoDeviceObjectType && !DoesObOpMatchType((uint64_t)ObjectType, (uint64_t)IoDeviceObjectType)) {
            return (NTSTATUS)0xC0000024L; // STATUS_OBJECT_TYPE_MISMATCH
        }
        IoReferenceDeviceIfValid(DevUc);
        if (HostObj) *HostObj = (PVOID)DevUc;
        return STATUS_SUCCESS;
    }

    if (_wcsnicmp(NameStr.c_str(), L"\\Driver\\", 8) == 0 && HostObj) {
        std::wstring LowerName = NameStr;
        for (wchar_t& Ch : LowerName) Ch = (wchar_t)towlower(Ch);

        static std::mutex SynthDrvMu;
        static std::unordered_map<std::wstring, uint64_t> SynthDrivers;
        static uint64_t DefaultDispatchSentinel = 0;
        std::lock_guard<std::mutex> Guard(SynthDrvMu);

        auto It = SynthDrivers.find(LowerName);
        if (It != SynthDrivers.end()) {
            *HostObj = (PVOID)It->second;
            return STATUS_SUCCESS;
        }

        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        if (Uc) {
            if (!DefaultDispatchSentinel) {
                DefaultDispatchSentinel = UnicornEmu::AllocateSentinel(
                    "IopSyntheticDriverDispatch", (PVOID)h_SyntheticDriverDefaultDispatch);
            }
            size_t NameBytes = (NameStr.size() + 1) * sizeof(wchar_t);
            const size_t DevObjExtBytes = 0x50u;
            size_t TotalBytes = sizeof(_DRIVER_OBJECT) + sizeof(_DEVICE_OBJECT) + DevObjExtBytes + NameBytes + 32;
            uint64_t DrvUc = UnicornMem::AllocateVariable(Uc, TotalBytes, "SyntheticNamedDriver");
            auto* DrvHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc);
            if (DrvUc && DrvHost) {
                memset(DrvHost, 0, TotalBytes);
                uint64_t DevUc = DrvUc + sizeof(_DRIVER_OBJECT);
                uint64_t DevExtUc = DevUc + sizeof(_DEVICE_OBJECT);
                uint64_t NameUc = DevExtUc + DevObjExtBytes;
                auto* DevHost = (_DEVICE_OBJECT*)((uint8_t*)DrvHost + sizeof(_DRIVER_OBJECT));
                auto* NameHost = (wchar_t*)((uint8_t*)DevHost + sizeof(_DEVICE_OBJECT) + DevObjExtBytes);
                memcpy(NameHost, NameStr.c_str(), NameBytes);

                DrvHost->Type = 4;
                DrvHost->Size = sizeof(_DRIVER_OBJECT);
                DrvHost->DeviceObject = (_DEVICE_OBJECT*)DevUc;
                DrvHost->DriverName.Length = (USHORT)(NameStr.size() * sizeof(wchar_t));
                DrvHost->DriverName.MaximumLength = (USHORT)NameBytes;
                DrvHost->DriverName.Buffer = (PWSTR)NameUc;
                for (int Mj = 0; Mj < 28; ++Mj) {
                    DrvHost->MajorFunction[Mj] = (decltype(DrvHost->MajorFunction[0]))DefaultDispatchSentinel;
                }

                DevHost->Type = 3;
                DevHost->Size = sizeof(_DEVICE_OBJECT);
                DevHost->ReferenceCount = 1;
                DevHost->DriverObject = (_DRIVER_OBJECT*)DrvUc;
                DevHost->StackSize = 1;
                IoInitDevObjExtension(DevUc, DevHost, DevExtUc, (uint8_t*)DevHost + sizeof(_DEVICE_OBJECT));

                SynthDrivers[LowerName] = DrvUc;
                ObjectDirectoryManager::RegisterSyntheticDriverName(NameStr);
                ObjectDirectoryManager::RegisterNamedObjectPath(DrvUc, NameStr);
                *HostObj = (PVOID)DrvUc;
                Logger::Log("{GRN}\tObReferenceObjectByName: synthesized %ls -> 0x%llx{RESET}\n", NameStr.c_str(), DrvUc);
                return STATUS_SUCCESS;
            }
        }
    }

    return 0xC0000034;
}

NTSTATUS h_ObOpenObjectByPointerWithTag(
    PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState,
    ACCESS_MASK DesiredAccess, uint64_t ObjectType, uint8_t AccessMode,
    ULONG Tag, PHANDLE Handle)
{
    Logger::Log("{CYN}\tObOpenObjectByPointerWithTag: object=%p tag=%08x{RESET}\n", Object, Tag);
    return h_ObOpenObjectByPointer(Object, HandleAttributes, PassedAccessState, DesiredAccess, ObjectType, (uint64_t)AccessMode, Handle);
}

NTSTATUS h_ObReferenceObjectByPointer(PVOID Object, ACCESS_MASK DesiredAccess, PVOID ObjectType, uint64_t AccessMode) {
    (void)ObjectType; (void)AccessMode;
    if (Object) {
        IoReferenceDeviceIfValid((uint64_t)Object);
    }
    Logger::Log("{CYN}\tObReferenceObjectByPointer: obj=%p access=0x%x -> %s{RESET}\n",
        Object, DesiredAccess, Object ? "SUCCESS" : "INVALID_PARAM");
    return Object ? STATUS_SUCCESS : (NTSTATUS)0xC000000D;
}

NTSTATUS h_ObCreateObjectType(PUNICODE_STRING TypeName, PVOID ObjectTypeInitializer, PVOID SecurityDescriptor, PVOID* ObjectType) {
    (void)TypeName; (void)ObjectTypeInitializer; (void)SecurityDescriptor;
    auto* HostOut = ObjectType ? UcPtr(ObjectType) : nullptr;
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t TypeUc = UnicornMem::AllocateVariable(Uc, sizeof(_OBJECT_TYPE) * 2, "CreatedObjectType");
    if (!TypeUc)
        return (NTSTATUS)0xC000009A;
    if (auto* TypeHost = (_OBJECT_TYPE*)UnicornMem::UcToHost(TypeUc)) {
        memset(TypeHost, 0, sizeof(_OBJECT_TYPE) * 2);
        TypeHost->TotalNumberOfObjects = 1;
    }
    *HostOut = (PVOID)TypeUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_ObCreateObjectTypeEx(PUNICODE_STRING TypeName, PVOID ObjectTypeInitializer, PVOID SecurityDescriptor, PVOID SddlOrFlags, PVOID* ObjectType) {
    (void)SddlOrFlags;
    return h_ObCreateObjectType(TypeName, ObjectTypeInitializer, SecurityDescriptor, ObjectType);
}

NTSTATUS h_ZwDuplicateObject(
    HANDLE SourceProcessHandle, HANDLE SourceHandle,
    HANDLE TargetProcessHandle, PHANDLE TargetHandle,
    ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options)
{
    constexpr ULONG kDuplicateCloseSource = 0x00000001u;
    auto HostTargetHandle = TargetHandle ? UcPtr(TargetHandle) : nullptr;
    Logger::Log("{CYN}\tZwDuplicateObject: src=%p dst=%p opts=0x%x{RESET}\n", SourceHandle, TargetProcessHandle, Options);
    if (!SourceHandle)
        return (NTSTATUS)0xC0000008L;

    if (SectionHandleManager::IsSectionHandle(SourceHandle)) {
        HANDLE DupH = SectionHandleManager::DuplicateHandle(SourceHandle);
        if (!DupH) return (NTSTATUS)0xC0000008L;
        if (HostTargetHandle) *HostTargetHandle = DupH;
        if (Options & kDuplicateCloseSource) h_ZwClose(SourceHandle);
        return STATUS_SUCCESS;
    }

    uint64_t SrcProcUc = ProcessVmManager::ResolveProcessHandleToUc(SourceProcessHandle);
    uint64_t DstProcUc = ProcessVmManager::ResolveProcessHandleToUc(TargetProcessHandle);
    ACCESS_MASK OrigGranted = 0x001FFFFFu;
    ULONG OrigAttrs = 0;
    ObCallbackManager::LookupHandleGrantedAccess(SourceHandle, OrigGranted, OrigAttrs);
    ACCESS_MASK ReqAccess = (Options & 0x00000002u /*DUPLICATE_SAME_ACCESS*/) ? OrigGranted : (DesiredAccess ? DesiredAccess : OrigGranted);
    ULONG EffAttrs = (Options & 0x00000004u /*DUPLICATE_SAME_ATTRIBUTES*/) ? OrigAttrs : HandleAttributes;

    uint64_t ThrUc = 0, Tid = 0;
    if (LookupSyntheticThreadByHandle(SourceHandle, ThrUc, Tid)) {
        ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
            2u /*OB_OPERATION_HANDLE_DUPLICATE*/, (EffAttrs & 0x200u) != 0,
            ThrUc, (uint64_t)PsThreadType, ReqAccess, SrcProcUc, DstProcUc, STATUS_SUCCESS);
        HANDLE NewH = AllocateUniqueSyntheticHandleForObject((PVOID)ThrUc, EffAttrs);
        ObCallbackManager::RecordHandleGrantedAccess(NewH, Granted, EffAttrs);
        if (HostTargetHandle) *HostTargetHandle = NewH;
        if (Options & kDuplicateCloseSource) h_ZwClose(SourceHandle);
        return STATUS_SUCCESS;
    }

    uint64_t ProcUc = LookupSyntheticProcessByHandle(SourceHandle);
    if ((uint64_t)(uintptr_t)SourceHandle == ~0ULL || (uint64_t)(uintptr_t)SourceHandle == 0xFFFFFFFFULL) {
        ProcUc = SrcProcUc;
    }
    if (ProcUc) {
        ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
            2u /*OB_OPERATION_HANDLE_DUPLICATE*/, (EffAttrs & 0x200u) != 0,
            ProcUc, (uint64_t)PsProcessType, ReqAccess, SrcProcUc, DstProcUc, STATUS_SUCCESS);
        HANDLE NewH = AllocateUniqueSyntheticHandleForObject((PVOID)ProcUc, EffAttrs);
        ObCallbackManager::RecordHandleGrantedAccess(NewH, Granted, EffAttrs);
        if (HostTargetHandle) *HostTargetHandle = NewH;
        if (Options & kDuplicateCloseSource) h_ZwClose(SourceHandle);
        return STATUS_SUCCESS;
    }

    if (DeviceTracker::IsGuestDeviceHandle(SourceHandle)) {
        uint64_t DevUc = 0, FoUc = 0;
        ACCESS_MASK DevAccess = ReqAccess;
        if (DeviceTracker::LookupGuestDeviceHandle(SourceHandle, DevUc, FoUc, &DevAccess)) {
            std::wstring DevName;
            {
                std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
                for (const auto& D : DeviceTracker::Devices) {
                    if (D.UcAddr == DevUc && !D.DeviceName.empty()) {
                        DevName = D.DeviceName;
                        break;
                    }
                }
            }
            if (!DevName.empty()) {
                HANDLE NewDevH = nullptr;
                NTSTATUS OpenSt = DeviceTracker::OpenGuestDeviceHandle(DevName.c_str(), NewDevH, ReqAccess ? ReqAccess : DevAccess);
                if (OpenSt >= 0 && NewDevH) {
                    if (HostTargetHandle) *HostTargetHandle = NewDevH;
                    if (Options & kDuplicateCloseSource) h_ZwClose(SourceHandle);
                    return STATUS_SUCCESS;
                }
            }
        }
        if (HostTargetHandle) *HostTargetHandle = SourceHandle;
        return STATUS_SUCCESS;
    }

    if ((uint64_t)(uintptr_t)SourceHandle >= 0xFFFF000000000000ULL ||
        ((uint64_t)(uintptr_t)SourceHandle & 0xFFFF0000ULL) == 0xFACE0000ULL) {
        if (HostTargetHandle) *HostTargetHandle = SourceHandle;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0xC0000008L; // Hermetic: never duplicate host KEVLAR.exe handles
}
