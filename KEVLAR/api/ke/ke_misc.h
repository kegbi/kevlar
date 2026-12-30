#pragma once
#include "include/common.h"
#include "api/ke/ke_apc.h"
#include <iosfwd>

_ETHREAD* h_KeGetCurrentThread();
uint64_t h_KeAreAllApcsDisabled();
uint64_t h_KeAreApcsDisabled();
ULONG h_KeQueryTimeIncrement();
NTSTATUS h_KeDelayExecutionThread(char WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval);
ULONG_PTR h_KeIpiGenericCall(PVOID BroadcastFunction, ULONG_PTR Context);
uint64_t h_KeGetCurrentIrql();
uint64_t h_KeRaiseIrqlToDpcLevel();
uint64_t h_KfRaiseIrql(UCHAR NewIrql);
void h_KeLowerIrql(UCHAR NewIrql);
void h_KfLowerIrql(UCHAR NewIrql);
LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency);
void h_KeStackAttachProcess(void* Process, void* ApcState);
void h_KeUnstackDetachProcess(void* ApcState);
uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber);
ULONG h_KeQueryActiveProcessorCount(PKAFFINITY ActiveProcessors);
KAFFINITY h_KeQueryActiveProcessors();
LONG h_KeSetPriorityThread(PVOID Thread, LONG Priority);
void h_KeStallExecutionProcessor(ULONG MicroSeconds);
void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime);
void h_KeQuerySystemTime(PLARGE_INTEGER CurrentTime);
ULONGLONG h_KeQueryInterruptTime();
ULONGLONG h_KeQueryInterruptTimePrecise(PULONG64 QpcTimeStamp);
ULONGLONG h_KeQueryUnbiasedInterruptTime();
NTSTATUS h_KeExpandKernelStackAndCalloutEx(PVOID Callout, PVOID Parameter, SIZE_T Size, BOOLEAN Wait, PVOID Context);
NTSTATUS h_KeExpandKernelStackAndCallout(PVOID Callout, PVOID Parameter, SIZE_T Size);
PVOID h_KeRegisterProcessorChangeCallback(PVOID CallbackFunction, PVOID CallbackContext, ULONG Flags);
void h_KeDeregisterProcessorChangeCallback(PVOID CallbackHandle);
uint32_t KeFireProcessorAddNotification(uint32_t ProcIndex);
void KeExportProcessorChangeSnapshot(std::ostream& Out);
void KeImportProcessorChangeSnapshotRow(uint64_t HandleUc, uint64_t FnUc, uint64_t CtxUc, uint32_t Flags);
void KeResetProcessorChangeCallbacks();
ULONG h_KeCheckProcessorAffinityEx(PVOID Affinity, ULONG Processor);
NTSTATUS h_KeRaiseUserException(NTSTATUS ExceptionCode);
ULONG h_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER ProcNumber);
ULONG h_KeGetCurrentProcessorNumber();
ULONG h_KeGetCurrentProcessorIndex();
NTSTATUS h_KeGetProcessorNumberFromIndex(ULONG ProcIndex, PPROCESSOR_NUMBER ProcNumber);
ULONG h_KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER ProcNumber);
void KeSetNtoskrnlKdbgBlock(uint64_t UcAddr, uint32_t Size);
NTSTATUS h_KdCopyDataBlock(PVOID OutBuffer);
NTSTATUS h_KeInitializeCrashDumpHeader(
    ULONG DumpType, ULONG Flags, PVOID Buffer, ULONG BufferSize, PULONG BufferNeeded);

void h_KeSetSystemAffinityThread(KAFFINITY Affinity);
KAFFINITY h_KeSetSystemAffinityThreadEx(KAFFINITY Affinity);
void h_KeRevertToUserAffinityThread();
void h_KeRevertToUserAffinityThreadEx(KAFFINITY Affinity);
void h_KeSetSystemGroupAffinityThread(PVOID Affinity, PVOID PreviousAffinity);
void h_KeRevertToUserGroupAffinityThread(PVOID PreviousAffinity);
USHORT h_KeQueryMaximumGroupCount();
USHORT h_KeQueryActiveGroupCount();
ULONG h_KeQueryMaximumProcessorCount();
ULONG h_KeQueryMaximumProcessorCountEx(USHORT GroupNumber);
KAFFINITY h_KeQueryGroupAffinity(USHORT GroupNumber);
NTSTATUS h_KeQueryLogicalProcessorRelationship(
    PPROCESSOR_NUMBER ProcessorNumber, uint32_t RelationshipType, PVOID Information, PULONG Length);

PVOID h_KeRegisterBoundCallback(PVOID CallbackRoutine);
NTSTATUS h_KeDeregisterBoundCallback(PVOID Handle);
uint32_t KeDispatchBoundCallbacks();
void KeExportBoundCallbacksSnapshot(std::ostream& Out);
void KeImportBoundCallbackSnapshotRow(uint64_t HandleUc, uint64_t RoutineUc);
PVOID h_KeRegisterNmiCallback(PVOID CallbackRoutine, PVOID Context);
NTSTATUS h_KeDeregisterNmiCallback(PVOID Handle);
bool KeDispatchNmiCallbacks(bool InitialHandled, uint32_t* OutInvokedCount = nullptr);
void KeExportNmiCallbacksSnapshot(std::ostream& Out);
void KeImportNmiCallbackSnapshotRow(uint64_t HandleUc, uint64_t RoutineUc, uint64_t ContextUc);
void KeResetAffinityAndBoundState();
