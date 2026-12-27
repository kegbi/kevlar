#pragma once
#include "include/common.h"

extern TOKEN_PRIVILEGES kernelToken[31];

NTSTATUS h_SeQueryInformationToken(PACCESS_TOKEN Token, TOKEN_INFORMATION_CLASS TokenInformationClass, PVOID* TokenInformation);
NTSTATUS h_SeCaptureSecurityDescriptor(PSECURITY_DESCRIPTOR OriginalSecurityDescriptor, char CurrentMode, ULONG PoolType, BOOLEAN CaptureIfKernel, PSECURITY_DESCRIPTOR* CapturedSecurityDescriptor);
NTSTATUS h_SeReleaseSecurityDescriptor(PSECURITY_DESCRIPTOR CapturedSecurityDescriptor, char CurrentMode, BOOLEAN CaptureIfKernel);
NTSTATUS h_SeQuerySecurityDescriptorInfo(PSECURITY_INFORMATION SecurityInformation, PSECURITY_DESCRIPTOR SecurityDescriptor, PULONG Length, PSECURITY_DESCRIPTOR* ObjectsSecurityDescriptor);
BOOLEAN h_SeValidSecurityDescriptor(ULONG Length, PSECURITY_DESCRIPTOR SecurityDescriptor);
NTSTATUS h_SeCreateClientSecurity(PVOID ClientThread, PSECURITY_QUALITY_OF_SERVICE ClientSecurityQos, BOOLEAN RemoteSession, PVOID ClientContext);
NTSTATUS h_SeImpersonateClientEx(PVOID ClientContext, PVOID ServerThread);
void h_SeImpersonateClient(PVOID ClientContext, PVOID ServerThread);
BOOLEAN h_SeSinglePrivilegeCheck(LUID PrivilegeValue, char PreviousMode);
BOOLEAN h_SePrivilegeCheck(PPRIVILEGE_SET RequiredPrivileges, PVOID SubjectSecurityContext, char AccessMode);
BOOLEAN h_SeAccessCheck(PSECURITY_DESCRIPTOR SecurityDescriptor, PVOID SubjectSecurityContext, BOOLEAN SubjectContextLocked, ACCESS_MASK DesiredAccess, ACCESS_MASK PreviouslyGrantedAccess, PPRIVILEGE_SET* Privileges, PGENERIC_MAPPING GenericMapping, char AccessMode, PACCESS_MASK GrantedAccess, PNTSTATUS AccessStatus);
BOOLEAN h_SeTokenIsAdmin(PACCESS_TOKEN Token);
BOOLEAN h_SeTokenIsRestricted(PACCESS_TOKEN Token);
void h_SeCaptureSubjectContext(PVOID SubjectContext);
void h_SeLockSubjectContext(PVOID SubjectContext);
void h_SeUnlockSubjectContext(PVOID SubjectContext);
void h_SeReleaseSubjectContext(PVOID SubjectContext);
