#include "include/common.h"
#include "api/mm/mm_ex_ext.h"
#include "api/ex/ex_pool.h"
#include "api/ex/ex_sync.h"
#include "api/mm/mm_mdl.h"
#include "api/mm/mm_pool.h"
#include "api/io/io_device.h"
#include "api/nt/nt_file.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_directory.h"
#include "api/ob/ob_object.h"
#include "api/ps/ps_process.h"
#include "api/ps/se_security_ops.h"
#include "core/registry/virtual_fs.h"
#include "core/loader/os_layout.h"
#include "core/memory/guest_page_tables.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace {

// Leaf mutex: never held across pool alloc/free or guest memory I/O.
std::mutex gMmExMu;
uint64_t gNextLuid = 0x1000ULL;
uint64_t gNextSecureHandle = 0x5345430000000001ULL;
std::unordered_set<uint64_t> gSecureHandles;
std::unordered_map<uint64_t, uint64_t> gIndependentAllocs;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

PVOID h_ExAllocatePoolWithTagPriority(uint32_t PoolType, SIZE_T NumberOfBytes, ULONG Tag, uint32_t Priority) {
    (void)Priority;
    return hM_AllocPoolTag(PoolType, NumberOfBytes, Tag);
}

void h_ExFlushLookasideListEx(PVOID Lookaside) {
    (void)Lookaside;
}

NTSTATUS h_ExReinitializeResourceLite(_ERESOURCE* Resource) {
    if (!Resource) return STATUS_INVALID_PARAMETER;
    return h_ExInitializeResourceLite(Resource);
}

NTSTATUS h_ExSetFirmwareEnvironmentVariable(
    PUNICODE_STRING VariableName,
    LPGUID VendorGuid,
    PVOID Value,
    ULONG ValueLength,
    ULONG Attributes) {
    (void)VariableName; (void)VendorGuid; (void)Value; (void)ValueLength; (void)Attributes;
    return STATUS_ACCESS_DENIED;
}

void h_ExSetResourceOwnerPointer(_ERESOURCE* Resource, PVOID OwnerPointer) {
    (void)Resource; (void)OwnerPointer;
}

void h_ExSetResourceOwnerPointerEx(_ERESOURCE* Resource, PVOID OwnerPointer, ULONG Flags) {
    (void)Resource; (void)OwnerPointer; (void)Flags;
}

BOOLEAN h_ExTryConvertSharedSpinLockExclusive(volatile LONG* SpinLock) {
    if (!SpinLock) return FALSE;
    return TRUE;
}

void h_MmAdvanceMdl(PMDL Mdl, ULONG NumberOfBytes) {
    if (!Mdl) return;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return;
    auto* HostMdl = (PMDL)UnicornMem::UcToHost((uint64_t)Mdl);
    if (!HostMdl) return;
    if (NumberOfBytes >= HostMdl->ByteCount) {
        HostMdl->ByteCount = 0;
        return;
    }
    HostMdl->ByteCount -= NumberOfBytes;
    const uint64_t NewOff = (uint64_t)HostMdl->ByteOffset + (uint64_t)NumberOfBytes;
    HostMdl->StartVa = (PVOID)((uint64_t)HostMdl->StartVa + (NewOff & ~0xFFFULL));
    HostMdl->ByteOffset = (ULONG)(NewOff & 0xFFFULL);
    if (HostMdl->MappedSystemVa) {
        HostMdl->MappedSystemVa = (PVOID)((uint64_t)HostMdl->MappedSystemVa + NumberOfBytes);
    }
}

NTSTATUS h_MmAllocateMdlForIoSpace(PVOID PhysicalAddressList, SIZE_T NumberOfEntries, PMDL* NewMdl) {
    if (!PhysicalAddressList || NumberOfEntries == 0 || !NewMdl) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_INVALID_PARAMETER;
    uint64_t Entry[2] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)PhysicalAddressList, Entry, sizeof(Entry)))
        return STATUS_INVALID_PARAMETER;
    const uint64_t PhysAddr = Entry[0];
    const SIZE_T Len = (SIZE_T)(Entry[1] ? Entry[1] : 0x1000ULL);
    PVOID Va = h_MmMapIoSpace(PhysAddr, Len, 1);
    if (!Va) return STATUS_INSUFFICIENT_RESOURCES;
    PMDL Mdl = h_IoAllocateMdl(Va, (ULONG)Len, FALSE, FALSE, nullptr);
    if (!Mdl) {
        h_MmUnmapIoSpace(Va, Len);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    h_MmBuildMdlForNonPagedPool(Mdl);
    uint64_t MdlVa = (uint64_t)Mdl;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)NewMdl, &MdlVa, sizeof(MdlVa))) {
        h_IoFreeMdl(Mdl);
        h_MmUnmapIoSpace(Va, Len);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

BOOLEAN h_MmIsDriverSuspectForVerifier(PVOID DriverObject) {
    (void)DriverObject;
    return FALSE;
}

BOOLEAN h_MmIsThisAnNtAsSystem() {
    return FALSE; // Workstation SKU by default.
}

void h_MmProbeAndLockSelectedPages(PMDL Mdl, PVOID SegmentList, uint32_t AccessMode, uint32_t Operation) {
    (void)SegmentList;
    h_MmProbeAndLockPages(Mdl, AccessMode, Operation);
}

ULONG h_MmQuerySystemSize() {
    return 2u; // MmLargeSystem
}

HANDLE h_MmSecureVirtualMemory(PVOID Address, SIZE_T Size, ULONG ProbeMode) {
    (void)Address; (void)Size; (void)ProbeMode;
    std::lock_guard<std::mutex> G(gMmExMu);
    uint64_t H = gNextSecureHandle++;
    gSecureHandles.insert(H);
    return (HANDLE)H;
}

void h_MmUnsecureVirtualMemory(HANDLE SecureHandle) {
    std::lock_guard<std::mutex> G(gMmExMu);
    gSecureHandles.erase((uint64_t)(uintptr_t)SecureHandle);
}

NTSTATUS h_ZwAllocateLocallyUniqueId(PLUID Luid) {
    if (!Luid) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;
    uint64_t Val = 0;
    {
        std::lock_guard<std::mutex> G(gMmExMu);
        Val = gNextLuid++;
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Luid, &Val, sizeof(Val))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_ZwQueryVolumeInformationFile(
    HANDLE FileHandle,
    PVOID IoStatusBlock,
    PVOID FsInformation,
    ULONG Length,
    uint32_t FsInformationClass) {
    (void)FileHandle;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;
    if (!FsInformation || Length < 8u) return STATUS_INFO_LENGTH_MISMATCH;

    std::vector<uint8_t> Buf(Length, 0u);
    ULONG Written = 0;
    if (FsInformationClass == 1u /*FileFsVolumeInformation*/) {
        if (Length < 0x18u) return STATUS_BUFFER_OVERFLOW;
        const wchar_t Label[] = L"System";
        const uint32_t LabelBytes = (uint32_t)(sizeof(Label) - sizeof(wchar_t));
        const uint32_t Serial = 0x12345678u;
        memcpy(Buf.data() + 0x08u, &Serial, 4);
        memcpy(Buf.data() + 0x0Cu, &LabelBytes, 4);
        Written = 0x18u;
        if (Length >= 0x18u + LabelBytes) {
            memcpy(Buf.data() + 0x18u, Label, LabelBytes);
            Written = 0x18u + LabelBytes;
        }
    } else if (FsInformationClass == 3u /*FileFsSizeInformation*/) {
        if (Length < 0x18u) return STATUS_BUFFER_OVERFLOW;
        const uint64_t TotalUnits = 1024ULL * 1024ULL * 16ULL;
        const uint64_t AvailUnits = 1024ULL * 1024ULL * 8ULL;
        const uint32_t SectorsPerUnit = 8u;
        const uint32_t BytesPerSector = 512u;
        memcpy(Buf.data() + 0x00u, &TotalUnits, 8);
        memcpy(Buf.data() + 0x08u, &AvailUnits, 8);
        memcpy(Buf.data() + 0x10u, &SectorsPerUnit, 4);
        memcpy(Buf.data() + 0x14u, &BytesPerSector, 4);
        Written = 0x18u;
    } else if (FsInformationClass == 4u /*FileFsDeviceInformation*/) {
        if (Length < 8u) return STATUS_BUFFER_OVERFLOW;
        const uint32_t DevType = 7u; // FILE_DEVICE_DISK
        const uint32_t Chars = 0x20000u; // FILE_DEVICE_IS_MOUNTED
        memcpy(Buf.data() + 0x00u, &DevType, 4);
        memcpy(Buf.data() + 0x04u, &Chars, 4);
        Written = 8u;
    } else if (FsInformationClass == 5u /*FileFsAttributeInformation*/) {
        if (Length < 0x0Cu) return STATUS_BUFFER_OVERFLOW;
        const uint32_t Attrs = 0x000300FFu;
        const uint32_t MaxComp = 255u;
        const wchar_t FsName[] = L"NTFS";
        const uint32_t FsNameBytes = (uint32_t)(sizeof(FsName) - sizeof(wchar_t));
        memcpy(Buf.data() + 0x00u, &Attrs, 4);
        memcpy(Buf.data() + 0x04u, &MaxComp, 4);
        memcpy(Buf.data() + 0x08u, &FsNameBytes, 4);
        Written = 0x0Cu;
        if (Length >= 0x0Cu + FsNameBytes) {
            memcpy(Buf.data() + 0x0Cu, FsName, FsNameBytes);
            Written = 0x0Cu + FsNameBytes;
        }
    } else {
        return STATUS_INVALID_INFO_CLASS;
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FsInformation, Buf.data(), Written))
        return STATUS_INVALID_PARAMETER;
    if (IoStatusBlock) {
        _IO_STATUS_BLOCK Isb{};
        Isb.Status = STATUS_SUCCESS;
        Isb.Information = Written;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)IoStatusBlock, &Isb, sizeof(Isb));
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwMakeTemporaryObject(HANDLE Handle) {
    if (!Handle)
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    ObClearPermanentFlagForHandle(Handle);
    const bool SecOk = SectionHandleManager::MakeSectionTemporary(Handle);
    const bool EvOk = ObjectDirectoryManager::MakeEventTemporary((uint64_t)(uintptr_t)Handle);
    const bool DirOk = ObjectDirectoryManager::MakeDirectoryTemporary(Handle);
    Logger::Log("{CYN}\tZwMakeTemporaryObject: handle=%p (sec=%d ev=%d dir=%d) -> STATUS_SUCCESS{RESET}\n",
        Handle, SecOk ? 1 : 0, EvOk ? 1 : 0, DirOk ? 1 : 0);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    (void)ProcessHandle;
    (void)ExitStatus;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwLoadDriver(PUNICODE_STRING DriverServiceName) {
    (void)DriverServiceName;
    return STATUS_PRIVILEGE_NOT_HELD;
}

NTSTATUS h_ZwUnloadDriver(PUNICODE_STRING DriverServiceName) {
    if (!DriverServiceName)
        return STATUS_INVALID_PARAMETER;
    auto* HostUs = UcPtr(DriverServiceName);
    if (!HostUs)
        return STATUS_INVALID_PARAMETER;
    std::wstring Name;
    if (HostUs->Buffer && HostUs->Length > 0) {
        if (const auto* HostBuf = UcPtr(HostUs->Buffer)) {
            Name.assign(HostBuf, HostUs->Length / sizeof(wchar_t));
        }
    }
    Logger::Log("{CYN}\tZwUnloadDriver: %ls -> STATUS_SUCCESS{RESET}\n", Name.c_str());
    return STATUS_SUCCESS;
}

PVOID h_MmMapMemoryDumpMdl(PMDL MemoryDumpMdl) {
    if (!MemoryDumpMdl) return nullptr;
    auto* HostMdl = UcPtr(MemoryDumpMdl);
    if (!HostMdl) return nullptr;
    if (HostMdl->MappedSystemVa)
        return HostMdl->MappedSystemVa;
    return (PVOID)((uint64_t)(uintptr_t)HostMdl->StartVa + (uint64_t)HostMdl->ByteOffset);
}

NTSTATUS h_MmCreateSection(
    PVOID* SectionObject,
    ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES* ObjectAttributes,
    PLARGE_INTEGER InputMaximumSize,
    ULONG SectionPageProtection,
    ULONG AllocationAttributes,
    HANDLE FileHandle,
    PVOID FileObject) {
    (void)DesiredAccess;
    if (!SectionObject) return STATUS_INVALID_PARAMETER;
    auto* HostOut = UcPtr(SectionObject);
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    std::wstring SecName;
    bool IsPermanent = false;
    if (ObjectAttributes) {
        if (auto* HostOa = UcPtr(ObjectAttributes)) {
            IsPermanent = (HostOa->Attributes & 0x10u /*OBJ_PERMANENT*/) != 0;
            if (HostOa->ObjectName) {
                if (auto* HostUs = UcPtr(HostOa->ObjectName); HostUs && HostUs->Buffer && HostUs->Length > 0) {
                    if (const auto* HostBuf = UcPtr(HostUs->Buffer)) {
                        SecName.assign(HostBuf, HostUs->Length / sizeof(wchar_t));
                    }
                }
            }
        }
    }

    HANDLE BackingFile = nullptr;
    bool CloseTempFile = false;
    if (FileHandle && FileHandle != INVALID_HANDLE_VALUE) {
        const uintptr_t Mapped = HandleManager::GetHandle((uintptr_t)FileHandle);
        BackingFile = Mapped ? (HANDLE)Mapped : FileHandle;
    } else if (FileObject) {
        HANDLE FoundH = nullptr;
        if (ObLookupHandleForGuestObject((uint64_t)FileObject, FoundH) &&
            FoundH && FoundH != INVALID_HANDLE_VALUE && (uintptr_t)FoundH < 0x10000000ULL) {
            BackingFile = FoundH;
        } else {
            _FILE_OBJECT Fo{};
            if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)FileObject, &Fo, sizeof(Fo)) &&
                Fo.FileName.Length > 0 && Fo.FileName.Buffer && Fo.FileName.Length <= 4096u) {
                std::wstring NtName(Fo.FileName.Length / sizeof(wchar_t), L'\0');
                if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)Fo.FileName.Buffer, NtName.data(), NtName.size() * sizeof(wchar_t))) {
                    std::wstring LocalPath = VirtualFs::NtPathToReadOnlyPathW(NtName.c_str());
                    if (!LocalPath.empty()) {
                        HANDLE H = CreateFileW(
                            LocalPath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                        if (H != INVALID_HANDLE_VALUE) {
                            BackingFile = H;
                            CloseTempFile = true;
                        }
                    }
                }
            }
        }
    }

    uint64_t MaxSz = 0;
    if (InputMaximumSize) {
        if (auto* HostMax = UcPtr(InputMaximumSize); HostMax && HostMax->QuadPart > 0) {
            MaxSz = (uint64_t)HostMax->QuadPart;
        }
    }
    if (MaxSz == 0 && BackingFile && BackingFile != INVALID_HANDLE_VALUE && (uintptr_t)BackingFile < 0x10000000ULL) {
        LARGE_INTEGER FileSz{};
        if (GetFileSizeEx(BackingFile, &FileSz) && FileSz.QuadPart > 0) {
            MaxSz = (uint64_t)FileSz.QuadPart;
        }
    }
    if (MaxSz == 0) MaxSz = 0x10000ULL;

    bool SecReadOnly = false;
    if (SectionPageProtection != 0) {
        const ULONG BaseProt = SectionPageProtection & 0xFFu;
        if (BaseProt == PAGE_READONLY || BaseProt == PAGE_EXECUTE || BaseProt == PAGE_EXECUTE_READ || BaseProt == PAGE_NOACCESS)
            SecReadOnly = true;
    }

    HANDLE SecH = nullptr;
    const NTSTATUS St = SectionHandleManager::CreateSection(
        MaxSz, BackingFile, SecName.empty() ? nullptr : SecName.c_str(),
        SecReadOnly, AllocationAttributes, nullptr, SecH, IsPermanent);
    if (CloseTempFile && BackingFile) {
        CloseHandle(BackingFile);
    }
    if (St < 0) {
        Logger::Log("{YEL}\tMmCreateSection: maxSize=0x%llx attrs=0x%x file=%p obj=%p -> 0x%08x{RESET}\n",
            (unsigned long long)MaxSz, AllocationAttributes, FileHandle, FileObject, (uint32_t)St);
        return St;
    }

    const uint64_t AllocUc = UnicornMem::AllocatePoolWithTag(Uc, 0xB0, 'ceSM');
    if (!AllocUc) {
        SectionHandleManager::FreeHandle(SecH);
        return (NTSTATUS)0xC000009AL;
    }
    const uint64_t SecObjUc = AllocUc + 0x30ULL;
    if (auto* AllocHost = (uint8_t*)UnicornMem::UcToHost(AllocUc)) {
        memset(AllocHost, 0, 0xB0);
        const uint64_t PtrCount = 1ULL;
        const uint64_t HandleCount = 0ULL;
        memcpy(AllocHost + 0x00, &PtrCount, sizeof(PtrCount));
        memcpy(AllocHost + 0x08, &HandleCount, sizeof(HandleCount));
        AllocHost[0x1B] = IsPermanent ? 0x12u : 0x02u;
    }
    SectionHandleManager::RegisterSectionObject(SecObjUc, SecH);
    *HostOut = (PVOID)SecObjUc;
    Logger::Log("{BLU}\tMmCreateSection: name=%ls maxSize=0x%llx attrs=0x%x -> obj=0x%llx{RESET}\n",
        SecName.empty() ? L"(anon)" : SecName.c_str(), (unsigned long long)MaxSz, AllocationAttributes, (unsigned long long)SecObjUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_MmMapViewInSessionSpace(PVOID Section, PVOID* MappedBase, PSIZE_T ViewSize) {
    if (!Section || !MappedBase || !ViewSize) return STATUS_INVALID_PARAMETER;
    auto* HostMappedBase = UcPtr(MappedBase);
    auto* HostViewSize = UcPtr(ViewSize);
    if (!HostMappedBase || !HostViewSize) return STATUS_INVALID_PARAMETER;
    uint64_t MappedVa = 0;
    uint64_t MappedSz = 0;
    const NTSTATUS St = SectionHandleManager::MapSectionView(
        (HANDLE)Section, 0, (uint64_t)*HostViewSize, 0,
        /*AutoCreateForSyntheticObject=*/true, MappedVa, MappedSz, 0, /*KernelSpace=*/true);
    if (St < 0) return St;
    *HostMappedBase = (PVOID)MappedVa;
    *HostViewSize = (SIZE_T)MappedSz;
    Logger::Log("{BLU}\tMmMapViewInSessionSpace: section=%p -> va=0x%llx size=0x%llx{RESET}\n",
        Section, (unsigned long long)MappedVa, (unsigned long long)MappedSz);
    return STATUS_SUCCESS;
}

NTSTATUS h_MmUnmapViewInSessionSpace(PVOID MappedBase) {
    if (!MappedBase) return STATUS_SUCCESS;
    const uint64_t Addr = (uint64_t)(uintptr_t)MappedBase;
    if (SectionHandleManager::UnmapSectionView(Addr)) return STATUS_SUCCESS;
    if (UnicornMem::IsTracked(Addr)) {
        UnicornMem::FreePool(CurrentUc(), Addr);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwQueryObject(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength) {
    auto* HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    auto* HostInfo = ObjectInformation ? UcPtr((uint8_t*)ObjectInformation) : nullptr;

    if (ObjectInformationClass == 0u) { // ObjectBasicInformation
        constexpr ULONG kReq = 0x38u;
        if (HostRetLen) *HostRetLen = kReq;
        if (!HostInfo || ObjectInformationLength < kReq)
            return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH
        memset(HostInfo, 0, kReq);
        ULONG Attrs = 0;
        if (Handle) {
            if (SectionHandleManager::IsSectionPermanent(Handle) ||
                ObjectDirectoryManager::IsPermanentEvent((uint64_t)(uintptr_t)Handle) ||
                ObjectDirectoryManager::IsPermanentDirectory(Handle) ||
                ObIsWrappedObjectPermanent(Handle)) {
                Attrs |= 0x10u; // OBJ_PERMANENT
            }
        }
        WriteLe<uint32_t>(HostInfo + 0x00, static_cast<uint32_t>(Attrs));       // Attributes
        WriteLe<uint32_t>(HostInfo + 0x04, static_cast<uint32_t>(0x001F0003u)); // GrantedAccess
        WriteLe<uint32_t>(HostInfo + 0x08, static_cast<uint32_t>(1u));          // HandleCount
        WriteLe<uint32_t>(HostInfo + 0x0C, static_cast<uint32_t>(2u));          // PointerCount
        return STATUS_SUCCESS;
    }
    if (ObjectInformationClass == 1u) { // ObjectNameInformation
        if (Handle) {
            return h_ObQueryNameString((PVOID)Handle, ObjectInformation, ObjectInformationLength, ReturnLength);
        }
        constexpr ULONG kReq = (ULONG)sizeof(UNICODE_STRING);
        if (HostRetLen) *HostRetLen = kReq;
        if (!HostInfo || ObjectInformationLength < kReq)
            return (NTSTATUS)0xC0000004L;
        memset(HostInfo, 0, kReq);
        return STATUS_SUCCESS;
    }
    if (ObjectInformationClass == 2u) { // ObjectTypeInformation
        const wchar_t* TypeName = L"Object";
        if (Handle) {
            std::wstring EvTmp;
            uint64_t ThrUc = 0, Tid = 0, TokUc = 0;
            if (SectionHandleManager::IsSectionHandle(Handle)) {
                TypeName = L"Section";
            } else if (ObjectDirectoryManager::IsDirectoryHandle(Handle)) {
                TypeName = L"Directory";
            } else if (ObjectDirectoryManager::LookupEventNameByHandleOrUc((uint64_t)(uintptr_t)Handle, EvTmp)) {
                TypeName = L"Event";
            } else if (VRegHandleManager::IsVRegHandle(Handle) || !VRegHandleManager::GetTrackedHostPath(Handle).empty()) {
                TypeName = L"Key";
            } else if (DeviceTracker::IsGuestDeviceHandle(Handle)) {
                TypeName = L"File";
            } else if (Handle == (HANDLE)-1 || LookupSyntheticProcessByHandle(Handle) != 0) {
                TypeName = L"Process";
            } else if (Handle == (HANDLE)-2 || LookupSyntheticThreadByHandle(Handle, ThrUc, Tid)) {
                TypeName = L"Thread";
            } else if (SeSecurityOps::LookupSyntheticTokenHandle(Handle, TokUc)) {
                TypeName = L"Token";
            }
        }
        const USHORT TypeBytes = (USHORT)(wcslen(TypeName) * sizeof(wchar_t));
        constexpr ULONG kHdr = 0x68u;
        const ULONG kReq = kHdr + TypeBytes + sizeof(wchar_t);
        if (HostRetLen) *HostRetLen = kReq;
        if (!HostInfo || ObjectInformationLength < kReq)
            return (NTSTATUS)0xC0000004L;
        memset(HostInfo, 0, kReq);
        auto* Us = (UNICODE_STRING*)HostInfo;
        Us->Length = TypeBytes;
        Us->MaximumLength = (USHORT)(TypeBytes + sizeof(wchar_t));
        Us->Buffer = (PWSTR)((uint64_t)(uintptr_t)ObjectInformation + kHdr);
        memcpy(HostInfo + kHdr, TypeName, TypeBytes + sizeof(wchar_t));
        return STATUS_SUCCESS;
    }

    if (HostRetLen) *HostRetLen = 0;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwSetSystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength) {
    (void)SystemInformation;
    Logger::Log("{GRY}\tZwSetSystemInformation: class=0x%x len=%u -> STATUS_SUCCESS{RESET}\n",
        SystemInformationClass, SystemInformationLength);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwDisplayString(PUNICODE_STRING String) {
    std::wstring Text;
    if (String) {
        if (auto* HostUs = UcPtr(String); HostUs && HostUs->Buffer && HostUs->Length > 0) {
            if (const auto* HostBuf = UcPtr(HostUs->Buffer)) {
                Text.assign(HostBuf, HostUs->Length / sizeof(wchar_t));
            }
        }
    }
    Logger::Log("{CYN}\tZwDisplayString: %ls{RESET}\n", Text.c_str());
    return STATUS_SUCCESS;
}

PVOID h_MmAllocateIndependentPagesEx(
    SIZE_T NumberOfBytes,
    ULONG NodeNumber,
    PVOID LargePageTable,
    ULONG Flags) {
    (void)NodeNumber;
    (void)LargePageTable;
    (void)Flags;
    if (NumberOfBytes == 0 || NumberOfBytes > (256ULL * 1024ULL * 1024ULL)) {
        return nullptr;
    }
    const uint64_t Aligned = PAGE_ALIGN_UP((uint64_t)NumberOfBytes);
    uc_engine* Uc = CurrentUc();
    if (!Uc) return nullptr;
    const uint64_t Va = UnicornMem::AllocatePoolWithTag(Uc, Aligned, 'dnIM');
    if (!Va) return nullptr;
    {
        std::lock_guard<std::mutex> G(gMmExMu);
        gIndependentAllocs[Va] = Aligned;
    }
    Logger::Log("{BLU}\tMmAllocateIndependentPagesEx: size=0x%llx -> 0x%llx{RESET}\n",
        (unsigned long long)Aligned, (unsigned long long)Va);
    return (PVOID)Va;
}

PVOID h_MmAllocateIndependentPages(SIZE_T NumberOfBytes, ULONG NodeNumber) {
    return h_MmAllocateIndependentPagesEx(NumberOfBytes, NodeNumber, nullptr, 0);
}

void h_MmFreeIndependentPages(PVOID BaseAddress, SIZE_T NumberOfBytes) {
    (void)NumberOfBytes;
    if (!BaseAddress) return;
    const uint64_t Va = (uint64_t)BaseAddress;
    {
        std::lock_guard<std::mutex> G(gMmExMu);
        gIndependentAllocs.erase(Va);
    }
    UnicornMem::FreePool(CurrentUc(), Va);
}

BOOLEAN h_MmSetPageProtection(PVOID VirtualAddress, SIZE_T NumberOfBytes, ULONG NewProtect) {
    if (!VirtualAddress || NumberOfBytes == 0) return FALSE;
    const uint64_t Base = (uint64_t)VirtualAddress & ~0xFFFULL;
    const uint64_t End = PAGE_ALIGN_UP((uint64_t)VirtualAddress + (uint64_t)NumberOfBytes);
    const uint64_t Span = (End > Base) ? (End - Base) : 0x1000ULL;
    const uint32_t UcPerms = NtProtectToUcPerms(NewProtect);
    uc_engine* Uc = CurrentUc();
    UnicornMem::SetPageProtection(Uc, Base, Span, UcPerms);
    if (Uc) {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_mem_protect(Uc, Base, Span, UcPerms);
    }
    GuestPageTables::NotifyVaRangeChanged(Base, Base + Span);
    return TRUE;
}

} // namespace

namespace MmExExt {

void RegisterExports() {
    Provider::AddFuncImpl("ExAllocatePoolWithTagPriority", h_ExAllocatePoolWithTagPriority);
    Provider::AddFuncImpl("ExFlushLookasideListEx", h_ExFlushLookasideListEx);
    Provider::AddFuncImpl("ExReinitializeResourceLite", h_ExReinitializeResourceLite);
    Provider::AddFuncImpl("ExSetFirmwareEnvironmentVariable", h_ExSetFirmwareEnvironmentVariable);
    Provider::AddFuncImpl("ExSetResourceOwnerPointer", h_ExSetResourceOwnerPointer);
    Provider::AddFuncImpl("ExSetResourceOwnerPointerEx", h_ExSetResourceOwnerPointerEx);
    Provider::AddFuncImpl("ExTryConvertSharedSpinLockExclusive", h_ExTryConvertSharedSpinLockExclusive);
    Provider::AddFuncImpl("MmAdvanceMdl", h_MmAdvanceMdl);
    Provider::AddFuncImpl("MmAllocateMdlForIoSpace", h_MmAllocateMdlForIoSpace);
    Provider::AddFuncImpl("MmIsDriverSuspectForVerifier", h_MmIsDriverSuspectForVerifier);
    Provider::AddFuncImpl("MmIsThisAnNtAsSystem", h_MmIsThisAnNtAsSystem);
    Provider::AddFuncImpl("MmProbeAndLockSelectedPages", h_MmProbeAndLockSelectedPages);
    Provider::AddFuncImpl("MmQuerySystemSize", h_MmQuerySystemSize);
    Provider::AddFuncImpl("MmSecureVirtualMemory", h_MmSecureVirtualMemory);
    Provider::AddFuncImpl("MmUnsecureVirtualMemory", h_MmUnsecureVirtualMemory);
    Provider::AddFuncImpl("MmMapMemoryDumpMdl", h_MmMapMemoryDumpMdl);
    Provider::AddFuncImpl("MmCreateSection", h_MmCreateSection);
    Provider::AddFuncImpl("MmMapViewInSessionSpace", h_MmMapViewInSessionSpace);
    Provider::AddFuncImpl("MmUnmapViewInSessionSpace", h_MmUnmapViewInSessionSpace);
    Provider::AddFuncImpl("ZwAllocateLocallyUniqueId", h_ZwAllocateLocallyUniqueId);
    Provider::AddFuncImpl("NtAllocateLocallyUniqueId", h_ZwAllocateLocallyUniqueId);
    Provider::AddFuncImpl("ZwQueryVolumeInformationFile", h_ZwQueryVolumeInformationFile);
    Provider::AddFuncImpl("NtQueryVolumeInformationFile", h_ZwQueryVolumeInformationFile);
    Provider::AddFuncImpl("ZwMakeTemporaryObject", h_ZwMakeTemporaryObject);
    Provider::AddFuncImpl("NtMakeTemporaryObject", h_ZwMakeTemporaryObject);
    Provider::AddFuncImpl("ZwTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("NtTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("ZwLoadDriver", h_ZwLoadDriver);
    Provider::AddFuncImpl("NtLoadDriver", h_ZwLoadDriver);
    Provider::AddFuncImpl("ZwUnloadDriver", h_ZwUnloadDriver);
    Provider::AddFuncImpl("NtUnloadDriver", h_ZwUnloadDriver);
    Provider::AddFuncImpl("ZwQueryObject", h_ZwQueryObject);
    Provider::AddFuncImpl("NtQueryObject", h_ZwQueryObject);
    Provider::AddFuncImpl("ZwSetSystemInformation", h_ZwSetSystemInformation);
    Provider::AddFuncImpl("NtSetSystemInformation", h_ZwSetSystemInformation);
    Provider::AddFuncImpl("ZwDisplayString", h_ZwDisplayString);
    Provider::AddFuncImpl("NtDisplayString", h_ZwDisplayString);
    Provider::AddFuncImpl("MmAllocateIndependentPages", h_MmAllocateIndependentPages);
    Provider::AddFuncImpl("MmAllocateIndependentPagesEx", h_MmAllocateIndependentPagesEx);
    Provider::AddFuncImpl("MmFreeIndependentPages", h_MmFreeIndependentPages);
    Provider::AddFuncImpl("MmSetPageProtection", h_MmSetPageProtection);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gMmExMu);
    gNextLuid = 0x1000ULL;
    gNextSecureHandle = 0x5345430000000001ULL;
    gSecureHandles.clear();
    gIndependentAllocs.clear();
}

} // namespace MmExExt
