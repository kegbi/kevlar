#pragma once
#include "include/common.h"
#include "api/ps/ps_notify.h"
#include <string>
#include <vector>

struct SyntheticProcessSnapshotEntry {
    uint64_t EprocessUc = 0;
    uint64_t Pid = 0;
    uint64_t ParentPid = 0;
    uint32_t SessionId = 0;
    int64_t  CreateTime100Ns = 0;
    std::wstring ImageName;
    std::vector<uint64_t> ThreadIds;
};
void CollectSyntheticProcessSnapshots(std::vector<SyntheticProcessSnapshotEntry>& OutList);
void RegisterExternalSyntheticProcess(uint64_t Pid, uint64_t EprocessUc);

PVOID h_PsGetProcessWow64Process(_EPROCESS* Process);
_PEB* h_PsGetProcessPeb(_EPROCESS* process);
HANDLE h_PsGetProcessInheritedFromUniqueProcessId(_EPROCESS* Process);
LONGLONG h_PsGetProcessCreateTimeQuadPart(_EPROCESS* process);
NTSTATUS LookupProcessByProcessIdInternal(HANDLE ProcessId, _EPROCESS** OutProcess);
NTSTATUS LookupThreadByThreadIdInternal(HANDLE ThreadId, PVOID* OutThread);
NTSTATUS h_PsLookupProcessByProcessId(HANDLE ProcessId, _EPROCESS** Process);
HANDLE h_PsGetProcessId(_EPROCESS* Process);
_EPROCESS* h_PsGetCurrentProcess();
_EPROCESS* h_PsGetCurrentThreadProcess();
HANDLE h_PsGetCurrentThreadId();
HANDLE h_PsGetCurrentThreadProcessId();
bool h_PsIsProtectedProcess(_EPROCESS* process);
PACCESS_TOKEN h_PsReferencePrimaryToken(_EPROCESS* Process);
NTSTATUS h_PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, BOOLEAN Remove);
NTSTATUS h_PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE ProcessHandle, void* ClientId, void* StartRoutine, PVOID StartContext);
NTSTATUS h_PsTerminateSystemThread(NTSTATUS exitstatus);
NTSTATUS h_PsSetCreateThreadNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsSetLoadImageNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsLookupThreadByThreadId(HANDLE ThreadId, PVOID* Thread);
HANDLE h_PsGetThreadId(_ETHREAD* Thread);
PVOID h_PsGetThreadTeb(_ETHREAD* Thread);
uint64_t EnsureSyntheticUserTeb(uc_engine* Uc, uint64_t Pid, uint64_t Tid, uint64_t PebUc);
HANDLE h_PsGetThreadProcessId(_ETHREAD* Thread);
HANDLE h_PsGetThreadProcess(_ETHREAD* Thread);
char* h_PsGetProcessImageFileName(_EPROCESS* Process);
BOOLEAN h_PsIsSystemThread(_ETHREAD* Thread);
NTSTATUS h_PsAcquireProcessExitSynchronization(_EPROCESS* Process);
void h_PsReleaseProcessExitSynchronization(_EPROCESS* Process);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx2(uint32_t NotifyType, PVOID NotifyInformation, BOOLEAN Remove);
NTSTATUS h_PsSuspendProcess(void* Process);
NTSTATUS h_PsResumeProcess(void* Process);
void* h_PsGetProcessSectionBaseAddress(void* Process);
NTSTATUS h_PsGetProcessExitStatus(void* Process);
void* h_PsGetProcessWin32Process(void* Process);
NTSTATUS h_NtGetNextProcess(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Flags, PHANDLE NewProcessHandle);
NTSTATUS h_NtGetNextThread(HANDLE ProcessHandle, HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Flags, PHANDLE NewThreadHandle);
uint64_t LookupSyntheticProcessByHandle(HANDLE Handle);
bool LookupSyntheticThreadByHandle(HANDLE Handle, uint64_t& OutEthreadUc, uint64_t& OutTid, ThreadContext** OutCtx = nullptr);
bool IsSyntheticProcessAddress(uint64_t Addr);
bool IsSyntheticThreadAddress(uint64_t Addr);
HANDLE LookupSyntheticHandleByObject(PVOID Object, ULONG HandleAttributes);
HANDLE AllocateUniqueSyntheticHandleForObject(PVOID Object, ULONG HandleAttributes);
PVOID h_PsGetProcessDebugPort(PVOID Process);
BOOLEAN h_PsGetProcessExitProcessCalled(PVOID Process);
uint32_t h_MmVerifyCallbackFunctionCheckFlags(PVOID Routine, uint32_t Flags);
NTSTATUS h_PsSetCreateThreadNotifyRoutineEx(uint32_t NotifyType, PVOID NotifyInformation);
NTSTATUS h_PsSetLoadImageNotifyRoutineEx(PVOID NotifyRoutine, uint64_t Flags);
NTSTATUS h_PspSetCreateThreadNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags);
NTSTATUS h_PspSetCreateProcessNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags);
PVOID h_ExAllocateCallBack(PVOID Function, PVOID Context);
uint8_t h_ExCompareExchangeCallBack(PVOID FastRefSlot, PVOID NewBlock, PVOID OldBlock);
uint64_t h_PsEtwTraceNotifyRoutine(PVOID Routine, uint32_t Index);
NTSTATUS h_SeRegisterImageVerificationCallback(uint32_t ImageType, uint32_t CallbackType, PVOID CallbackFunction, PVOID CallbackContext, PVOID Token, PVOID* CallbackHandle);
void h_SeUnregisterImageVerificationCallback(PVOID CallbackHandle);
void h_PsDereferencePrimaryToken(PACCESS_TOKEN PrimaryToken);
void h_PsDereferenceImpersonationToken(PACCESS_TOKEN ImpersonationToken);
void h_PsRevertToSelf();
NTSTATUS h_ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ClientId);
NTSTATUS h_ZwOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ClientId);
ULONG h_PsGetThreadFreezeCount(PVOID Thread);
BOOLEAN h_PsGetVersion(PULONG MajorVersion, PULONG MinorVersion, PULONG BuildNumber, PUNICODE_STRING CSDVersion);
