#include "include/common.h"
#include "api/ps/ob_se_ext.h"
#include "api/ob/ob_object.h"
#include "api/nt/nt_file.h"
#include "api/ps/ps_process.h"
#include "core/loader/os_layout.h"
#include "core/exec/timing_spoof.h"
#include "host/config/config.h"
#include <cstdint>
#include <cstring>
#include <string>

namespace {

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

NTSTATUS h_ObReferenceObjectByHandleWithTag(
    HANDLE Handle,
    ACCESS_MASK DesiredAccess,
    _OBJECT_TYPE* ObjectType,
    uint64_t AccessMode,
    ULONG Tag,
    PVOID* Object,
    void* HandleInformation) {
    (void)Tag;
    return h_ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType, AccessMode, Object, HandleInformation);
}

NTSTATUS h_ObReferenceObjectByPointerWithTag(
    PVOID Object,
    ACCESS_MASK DesiredAccess,
    PVOID ObjectType,
    uint64_t AccessMode,
    ULONG Tag) {
    (void)Tag;
    return h_ObReferenceObjectByPointer(Object, DesiredAccess, ObjectType, AccessMode);
}

NTSTATUS h_ObDereferenceObjectDeferDeleteWithTag(PVOID Object, ULONG Tag) {
    (void)Tag;
    return h_ObDereferenceObjectDeferDelete(Object);
}

NTSTATUS h_ObCloseHandle(HANDLE Handle, uint8_t PreviousMode) {
    (void)PreviousMode;
    return h_ZwClose(Handle);
}

NTSTATUS h_SeLocateProcessImageName(PVOID Process, PVOID* OutUnicodeString) {
    if (!Process || !OutUnicodeString) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    std::wstring Path = L"\\Device\\HarddiskVolume3\\Windows\\System32\\ntoskrnl.exe";
    if (auto* HostProc = (_EPROCESS*)UnicornMem::UcToHost((uint64_t)Process)) {
        const uint64_t Pid = (uint64_t)(uintptr_t)OsLayout::GetProcessId(HostProc);
        if (Pid != 0 && Pid != 4) {
            if (!KevlarGlobal::HostProcPathW.empty()) {
                Path = KevlarGlobal::HostProcPathW;
            } else if (!KevlarGlobal::HostProcName.empty()) {
                std::wstring NameW(KevlarGlobal::HostProcName.begin(), KevlarGlobal::HostProcName.end());
                Path = L"\\Device\\HarddiskVolume3\\Program Files\\App\\" + NameW;
            } else {
                Path = L"\\Device\\HarddiskVolume3\\Program Files\\App\\client_app.exe";
            }
        }
    }

    const USHORT ByteLen = (USHORT)(Path.size() * sizeof(wchar_t));
    const size_t AllocBytes = sizeof(UNICODE_STRING) + ByteLen + sizeof(wchar_t);
    uint64_t UsUc = UnicornMem::AllocatePoolWithTag(Uc, AllocBytes, 'mIeS');
    if (!UsUc) return (NTSTATUS)0xC000009AL;
    auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(UsUc);
    if (!HostBuf) {
        UnicornMem::FreePool(Uc, UsUc);
        return (NTSTATUS)0xC0000001L;
    }
    memset(HostBuf, 0, AllocBytes);
    auto* Us = (UNICODE_STRING*)HostBuf;
    Us->Length = ByteLen;
    Us->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
    Us->Buffer = (PWSTR)(UsUc + sizeof(UNICODE_STRING));
    memcpy(HostBuf + sizeof(UNICODE_STRING), Path.c_str(), ByteLen + sizeof(wchar_t));

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutUnicodeString, &UsUc, sizeof(UsUc))) {
        UnicornMem::FreePool(Uc, UsUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS AssignSecurityCommon(PVOID ExplicitDescriptor, PVOID* OutNewDescriptor) {
    if (!OutNewDescriptor) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    const size_t DefaultSdBytes = sizeof(SECURITY_DESCRIPTOR_RELATIVE);
    size_t CopyLen = DefaultSdBytes;
    std::vector<uint8_t> Local(DefaultSdBytes, 0u);
    Local[0] = 1u; // Revision
    Local[2] = 0x04u; // SE_DACL_PRESENT
    Local[3] = 0x80u; // SE_SELF_RELATIVE

    if (ExplicitDescriptor) {
        uint8_t Hdr[20] = {};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)ExplicitDescriptor, Hdr, sizeof(Hdr))) {
            CopyLen = sizeof(Hdr);
            Local.assign(Hdr, Hdr + sizeof(Hdr));
        }
    }

    uint64_t SdUc = UnicornMem::AllocatePoolWithTag(Uc, CopyLen, 'dSeS');
    if (!SdUc) return (NTSTATUS)0xC000009AL;
    if (!UnicornMem::WriteGuestBytes(Uc, SdUc, Local.data(), Local.size())) {
        UnicornMem::FreePool(Uc, SdUc);
        return STATUS_INVALID_PARAMETER;
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutNewDescriptor, &SdUc, sizeof(SdUc))) {
        UnicornMem::FreePool(Uc, SdUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_SeAssignSecurity(
    PVOID ParentDescriptor,
    PVOID ExplicitDescriptor,
    PVOID* NewDescriptor,
    BOOLEAN IsDirectoryObject,
    PVOID SubjectContext,
    PVOID GenericMapping,
    ULONG PoolType) {
    (void)ParentDescriptor; (void)IsDirectoryObject; (void)SubjectContext; (void)GenericMapping; (void)PoolType;
    return AssignSecurityCommon(ExplicitDescriptor, NewDescriptor);
}

NTSTATUS h_SeAssignSecurityEx(
    PVOID ParentDescriptor,
    PVOID ExplicitDescriptor,
    PVOID* NewDescriptor,
    PVOID ObjectType,
    BOOLEAN IsDirectoryObject,
    ULONG AutoInheritFlags,
    PVOID SubjectContext,
    PVOID GenericMapping,
    ULONG PoolType) {
    (void)ParentDescriptor; (void)ObjectType; (void)IsDirectoryObject; (void)AutoInheritFlags;
    (void)SubjectContext; (void)GenericMapping; (void)PoolType;
    return AssignSecurityCommon(ExplicitDescriptor, NewDescriptor);
}

NTSTATUS h_SeDeassignSecurity(PVOID* SecurityDescriptor) {
    if (!SecurityDescriptor) return STATUS_SUCCESS;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;
    uint64_t SdUc = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)SecurityDescriptor, &SdUc, sizeof(SdUc)))
        return STATUS_INVALID_PARAMETER;
    uint64_t Zero = 0;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptor, &Zero, sizeof(Zero));
    if (SdUc && UnicornMem::IsTracked(SdUc)) {
        UnicornMem::FreePool(Uc, SdUc);
    }
    return STATUS_SUCCESS;
}

BOOLEAN h_PsIsSystemProcess(_EPROCESS* Process) {
    if (!Process) return FALSE;
    if ((uint64_t)Process == EPROCESS_BASE_UC) return TRUE;
    auto* HostProc = UcPtr(Process);
    if (!HostProc) return FALSE;
    if (OsLayout::GetProcessId(HostProc) == (PVOID)4) return TRUE;
    const uint32_t FlagsOff = OsLayout::GetActiveKernelOffsets().EpProtection + 2u;
    const uint32_t Flags = *(const uint32_t*)((const uint8_t*)HostProc + FlagsOff);
    return ((Flags & 0x1000u) != 0) ? TRUE : FALSE;
}

BOOLEAN h_PsIsProcessBeingDebugged(_EPROCESS* Process) {
    if (KevlarGlobal::SyntheticDebugPort != 0) return TRUE;
    if (!Process) return FALSE;
    auto* HostProc = UcPtr(Process);
    if (!HostProc) return FALSE;
    return (OsLayout::GetProcessDebugPort(HostProc) != nullptr) ? TRUE : FALSE;
}

UCHAR h_PsGetProcessSignatureLevel(_EPROCESS* Process, UCHAR* SectionSignatureLevel) {
    UCHAR SigLevel = 0;
    UCHAR SecSigLevel = 0;
    auto* HostProc = Process ? UcPtr(Process) : nullptr;
    if (HostProc) {
        const uint32_t ProtOff = OsLayout::GetActiveKernelOffsets().EpProtection;
        if (ProtOff >= 2u) {
            SigLevel = *((const uint8_t*)HostProc + ProtOff - 2u);
            SecSigLevel = *((const uint8_t*)HostProc + ProtOff - 1u);
        }
        if (SigLevel == 0 && SecSigLevel == 0 && h_PsIsSystemProcess(Process)) {
            SigLevel = 0x3Cu;
            SecSigLevel = 0x0Cu;
        }
    }
    if (SectionSignatureLevel) {
        if (auto* HostSecSig = UcPtr(SectionSignatureLevel)) {
            *HostSecSig = SecSigLevel;
        }
    }
    return SigLevel;
}

LONGLONG h_PsGetThreadCreateTime(_ETHREAD* Thread) {
    if (!Thread) return GetBootSystemTime100Ns();
    auto* HostThread = UcPtr(Thread);
    if (!HostThread) return GetBootSystemTime100Ns();
    const uint32_t CreateTimeOff = OsLayout::GetActiveKernelOffsets().EtStartAddress - 0x20u;
    const int64_t Val = *(const int64_t*)((const uint8_t*)HostThread + CreateTimeOff);
    return (Val != 0) ? Val : GetBootSystemTime100Ns();
}

PVOID h_PsGetCurrentProcessWow64Process() {
    return h_PsGetProcessWow64Process(h_PsGetCurrentProcess());
}

NTSTATUS h_PsGetThreadExitStatus(_ETHREAD* Thread) {
    if (!Thread || !UcPtr(Thread))
        return STATUS_INVALID_PARAMETER;
    return (NTSTATUS)0x00000103L; // STATUS_PENDING
}

ULONG h_PsGetProcessSessionId(_EPROCESS* Process) {
    if (!Process || h_PsIsSystemProcess(Process))
        return 0u;
    return 1u;
}

BOOLEAN h_PsIsProtectedProcessLight(_EPROCESS* Process) {
    if (!Process) return FALSE;
    auto* HostProc = UcPtr(Process);
    if (!HostProc) return FALSE;
    const uint32_t ProtOff = OsLayout::GetActiveKernelOffsets().EpProtection;
    const uint8_t Prot = *((const uint8_t*)HostProc + ProtOff);
    return ((Prot & 7u) == 1u) ? TRUE : FALSE;
}

NTSTATUS h_PsSetContextThread(_ETHREAD* Thread, PVOID ThreadContext, UCHAR Mode) {
    (void)Mode;
    if (!Thread || !UcPtr(Thread) || !ThreadContext || !UcPtr((uint8_t*)ThreadContext))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

BOOLEAN h_ObFindHandleForObject(
    _EPROCESS* Process,
    PVOID Object,
    PVOID ObjectType,
    PVOID HandleInfo,
    PHANDLE Handle) {
    (void)Process;
    (void)Object;
    (void)ObjectType;
    (void)HandleInfo;
    if (Handle) {
        if (auto* HostHandle = UcPtr(Handle))
            *HostHandle = nullptr;
    }
    return FALSE;
}

} // namespace

namespace ObSeExt {

void RegisterExports() {
    Provider::AddFuncImpl("ObReferenceObjectByHandleWithTag", h_ObReferenceObjectByHandleWithTag);
    Provider::AddFuncImpl("ObReferenceObjectByPointerWithTag", h_ObReferenceObjectByPointerWithTag);
    Provider::AddFuncImpl("ObDereferenceObjectDeferDeleteWithTag", h_ObDereferenceObjectDeferDeleteWithTag);
    Provider::AddFuncImpl("ObCloseHandle", h_ObCloseHandle);
    Provider::AddFuncImpl("ObFindHandleForObject", h_ObFindHandleForObject);
    Provider::AddFuncImpl("SeLocateProcessImageName", h_SeLocateProcessImageName);
    Provider::AddFuncImpl("SeAssignSecurity", h_SeAssignSecurity);
    Provider::AddFuncImpl("SeAssignSecurityEx", h_SeAssignSecurityEx);
    Provider::AddFuncImpl("SeDeassignSecurity", h_SeDeassignSecurity);
    Provider::AddFuncImpl("PsIsSystemProcess", h_PsIsSystemProcess);
    Provider::AddFuncImpl("PsIsProcessBeingDebugged", h_PsIsProcessBeingDebugged);
    Provider::AddFuncImpl("PsGetProcessSignatureLevel", h_PsGetProcessSignatureLevel);
    Provider::AddFuncImpl("PsGetThreadCreateTime", h_PsGetThreadCreateTime);
    Provider::AddFuncImpl("PsGetCurrentProcessWow64Process", h_PsGetCurrentProcessWow64Process);
    Provider::AddFuncImpl("PsGetThreadExitStatus", h_PsGetThreadExitStatus);
    Provider::AddFuncImpl("PsGetProcessSessionId", h_PsGetProcessSessionId);
    Provider::AddFuncImpl("PsIsProtectedProcessLight", h_PsIsProtectedProcessLight);
    Provider::AddFuncImpl("PsSetContextThread", h_PsSetContextThread);
}

void ResetAll() {}

} // namespace ObSeExt
