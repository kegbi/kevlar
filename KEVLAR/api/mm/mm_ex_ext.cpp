#include "include/common.h"
#include "api/mm/mm_ex_ext.h"
#include "api/ex/ex_pool.h"
#include "api/ex/ex_sync.h"
#include "api/mm/mm_mdl.h"
#include "api/mm/mm_pool.h"
#include "api/nt/nt_file.h"
#include "core/loader/os_layout.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_set>

namespace {

// Leaf mutex: never held across pool alloc/free or guest memory I/O.
std::mutex gMmExMu;
uint64_t gNextLuid = 0x1000ULL;
uint64_t gNextSecureHandle = 0x5345430000000001ULL;
std::unordered_set<uint64_t> gSecureHandles;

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
    (void)Handle;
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
    (void)DriverServiceName;
    return STATUS_PRIVILEGE_NOT_HELD;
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
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gMmExMu);
    gNextLuid = 0x1000ULL;
    gNextSecureHandle = 0x5345430000000001ULL;
    gSecureHandles.clear();
}

} // namespace MmExExt
