#pragma once
#include "include/common.h"
#include <iosfwd>
#include <string>

typedef struct _CALLBACK_OBJECT {
    ULONG Signature;
    KSPIN_LOCK Lock;
    LIST_ENTRY RegisteredCallbacks;
    BOOLEAN AllowMultipleCallbacks;
    UCHAR reserved[3];
} CALLBACK_OBJECT;

NTSTATUS h_ExCreateCallback(void* CallbackObject, void* ObjectAttributes, bool Create, bool AllowMultipleCallbacks);
PVOID h_ExRegisterCallback(PVOID CallbackObject, PVOID CallbackFunction, PVOID CallbackContext);
void h_ExUnregisterCallback(PVOID CallbackRegistration);
void h_ExNotifyCallback(PVOID CallbackObject, PVOID Argument1, PVOID Argument2);
NTSTATUS h_ExUuidCreate(GUID* Uuid);
void h_ExRaiseStatus(NTSTATUS Status);
void h_RtlRaiseException(PVOID ExceptionRecord);
void h_ExRaiseAccessViolation();
void h_ExRaiseDatatypeMisalignment();
void h_ExSystemTimeToLocalTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER LocalTime);
void h_ExLocalTimeToSystemTime(PLARGE_INTEGER LocalTime, PLARGE_INTEGER SystemTime);
NTSTATUS h_ExGetFirmwareEnvironmentVariable(PUNICODE_STRING VariableName, LPGUID VendorGuid, PVOID Value, PULONG ValueLength, PULONG Attributes);
ULONG h_ExGetFirmwareType();
void ExCallbackExportSnapshot(std::ostream& Out);
void ExCallbackImportNamedRow(uint64_t CallbackObjectUc, const std::string& HexLowerName);
void ExCallbackImportRegistrationRow(uint64_t CallbackObjectUc, uint64_t RegistrationUc);
void ExCallbackResetSnapshotState();
uint32_t ExFireNamedSystemCallback(const std::wstring& Name, PVOID Argument1, PVOID Argument2);

PVOID h_ExAllocateTimer(PVOID Callback, PVOID CallbackContext, ULONG Attributes);
BOOLEAN h_ExSetTimer(PVOID Timer, LONGLONG DueTime, LONGLONG Period, PVOID Parameters);
BOOLEAN h_ExCancelTimer(PVOID Timer, PVOID Parameters);
BOOLEAN h_ExDeleteTimer(PVOID Timer, BOOLEAN Cancel, BOOLEAN Wait, PVOID Parameters);
ULONG h_ExSetTimerResolution(ULONG DesiredTime, BOOLEAN SetResolution);
void h_ExQueryTimerResolution(PULONG MaximumTime, PULONG MinimumTime, PULONG CurrentTime);
NTSTATUS h_ZwSetTimerResolution(ULONG DesiredResolution, BOOLEAN SetResolution, PULONG CurrentResolution);
NTSTATUS h_ZwQueryTimerResolution(PULONG MaximumResolution, PULONG MinimumResolution, PULONG CurrentResolution);
NTSTATUS h_ZwQuerySystemTime(PLARGE_INTEGER SystemTime);
NTSTATUS h_ZwSetSystemTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER PreviousTime);
void ExResetTimerSubsystem();
void ExExportTimerSnapshot(std::ostream& Out);
void ExImportTimerSnapshotRow(uint64_t TimerUc, uint64_t CallbackUc, uint64_t ContextUc, uint32_t Attributes);
NTSTATUS h_ExRegisterExtension(uint64_t OutExtensionPtrUc, uint32_t RegistrationVersion, uint64_t RegistrationInfoUc);
void h_ExUnregisterExtension(uint64_t ExtensionUc);
NTSTATUS h_KseRegisterShim(uint64_t ShimUc, uint64_t DriverObjectUc, uint64_t ContextUc);
PVOID h_FirstEntrySList(PVOID ListHead);
void h_ExCleanupRundownProtectionCacheAware(PVOID RunRefCacheAware);
