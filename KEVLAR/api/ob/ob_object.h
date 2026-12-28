#pragma once
#include "include/common.h"
#include <iosfwd>
#include <string>

uint64_t h_ObfDereferenceObject(PVOID obj);
LONG_PTR h_ObfReferenceObject(PVOID Object);
NTSTATUS h_ObOpenObjectByPointer(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType, uint64_t AccessMode, PHANDLE Handle);
NTSTATUS h_ObQueryNameString(PVOID Object, PVOID ObjectNameInfo, ULONG Length, PULONG ReturnLength);
NTSTATUS h_ObReferenceObjectByHandle(HANDLE handle, ACCESS_MASK DesiredAccess, _OBJECT_TYPE* ObjectType, uint64_t AccessMode, PVOID* Object, void* HandleInformation);
NTSTATUS h_ObRegisterCallbacks(PVOID CallbackRegistration, PVOID* RegistrationHandle);
void h_ObUnRegisterCallbacks(PVOID RegistrationHandle);
USHORT h_ObGetFilterVersion();
NTSTATUS h_ObGetObjectSecurity(PVOID Object, PVOID* SecurityDescriptor, PBOOLEAN MemoryAllocated);
void h_ObReleaseObjectSecurity(PVOID SecurityDescriptor, BOOLEAN MemoryAllocated);
NTSTATUS h_ObSetSecurityObjectByPointer(PVOID Object, ULONG SecurityInformation, PVOID SecurityDescriptor);
NTSTATUS h_NtSetSecurityObject(HANDLE Handle, ULONG SecurityInformation, PVOID SecurityDescriptor);
NTSTATUS h_ObDereferenceObjectDeferDelete(PVOID Object);
void h_ObDereferenceObjectWithTag(PVOID Object, ULONG Tag);
void h_ObMakeTemporaryObject(PVOID Object);
BOOLEAN h_ObIsKernelHandle(HANDLE Handle);
void ObClearPermanentFlagForHandle(HANDLE Handle);
bool ObIsWrappedObjectPermanent(HANDLE Handle);
bool ObLookupHandleForGuestObject(uint64_t GuestObjUc, HANDLE& OutHandle);
NTSTATUS h_ObOpenObjectByName(OBJECT_ATTRIBUTES* ObjectAttributes, void* ObjectType, uint8_t AccessMode, void* AccessState, ACCESS_MASK DesiredAccess, void* ParseContext, PHANDLE Handle);
NTSTATUS h_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes, void* AccessState, ACCESS_MASK DesiredAccess, void* ObjectType, uint8_t AccessMode, void* ParseContext, PVOID* Object);
NTSTATUS h_ObOpenObjectByPointerWithTag(PVOID Object, ULONG HandleAttributes, PVOID PassedAccessState, ACCESS_MASK DesiredAccess, uint64_t ObjectType, uint8_t AccessMode, ULONG Tag, PHANDLE Handle);
NTSTATUS h_ObReferenceObjectByPointer(PVOID Object, ACCESS_MASK DesiredAccess, PVOID ObjectType, uint64_t AccessMode);
NTSTATUS h_ObCreateObjectType(PUNICODE_STRING TypeName, PVOID ObjectTypeInitializer, PVOID SecurityDescriptor, PVOID* ObjectType);
NTSTATUS h_ObCreateObjectTypeEx(PUNICODE_STRING TypeName, PVOID ObjectTypeInitializer, PVOID SecurityDescriptor, PVOID SddlOrFlags, PVOID* ObjectType);
void ObUnregisterClosedHandle(HANDLE Handle);
bool DoesObOpMatchType(uint64_t OpTypePtrUc, uint64_t TargetTypeUc);

namespace ObCallbackManager {
    bool HasRegisteredCallbacks();
    ACCESS_MASK DispatchHandleCallbacks(
        uint32_t Operation, // 1 = OB_OPERATION_HANDLE_CREATE, 2 = OB_OPERATION_HANDLE_DUPLICATE
        bool IsKernelHandle,
        uint64_t ObjectUc,
        uint64_t ObjectTypeUc,
        ACCESS_MASK OriginalDesiredAccess,
        uint64_t SourceProcUc,
        uint64_t TargetProcUc,
        NTSTATUS ReturnStatus);
    void RecordHandleGrantedAccess(HANDLE Handle, ACCESS_MASK GrantedAccess, ULONG HandleAttributes = 0);
    bool LookupHandleGrantedAccess(HANDLE Handle, ACCESS_MASK& OutGrantedAccess, ULONG& OutAttributes);
    void EraseHandleGrantedAccess(HANDLE Handle);
    void ExportSnapshot(std::ostream& Out);
    void ImportSetSnapshotRow(uint64_t Handle, uint16_t Version, uint64_t RegContext, const std::string& HexAltitude);
    void ImportOpSnapshotRow(uint64_t Handle, uint64_t ObjectTypePtrUc, uint32_t Operations, uint64_t PreUc, uint64_t PostUc);
    void ResetAll();
}
