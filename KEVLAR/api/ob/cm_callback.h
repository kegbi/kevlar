#pragma once
#include "include/common.h"
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

NTSTATUS h_CmRegisterCallbackEx(PVOID Function, PUNICODE_STRING Altitude, PVOID Driver, PVOID Context, PLARGE_INTEGER Cookie, PVOID Reserved);
NTSTATUS h_CmUnRegisterCallback(LARGE_INTEGER Cookie);
NTSTATUS h_CmRegisterCallback(PVOID Function, PVOID Context, PLARGE_INTEGER Cookie);
NTSTATUS h_CmpRegisterCallbackInternal(PVOID Function, PVOID Context, PUNICODE_STRING Altitude,
    uint64_t Legacy, uint64_t AllowProtected, PLARGE_INTEGER Cookie);
NTSTATUS h_CmCallbackGetKeyObjectID(PLARGE_INTEGER Cookie, PVOID Object, PULONG_PTR ObjectID, PUNICODE_STRING* ObjectName);
NTSTATUS h_CmCallbackGetKeyObjectIDEx(PLARGE_INTEGER Cookie, PVOID Object, PULONG_PTR ObjectID, PUNICODE_STRING* ObjectName, ULONG Flags);
void h_CmCallbackReleaseKeyObjectIDEx(PUNICODE_STRING ObjectName);
NTSTATUS h_CmSetCallbackObjectContext(PVOID Object, PLARGE_INTEGER Cookie, PVOID NewContext, PVOID* OldContext);
void h_CmGetCallbackVersion(PULONG Major, PULONG Minor);

namespace CmKeyObjects {
uint64_t GetOrCreateKeyObject(HANDLE KeyHandle, const std::wstring& NtPath);
uint64_t LookupKeyObjectByHandle(HANDLE KeyHandle);
bool LookupKeyObjectPath(uint64_t ObjectOrHandle, std::wstring& OutPath, uint64_t& OutKeyObjUc);
void ReleaseKeyHandle(HANDLE KeyHandle);
uint64_t GetObjectContext(uint64_t KeyObjUc, int64_t Cookie);
void SetObjectContext(uint64_t KeyObjUc, int64_t Cookie, uint64_t NewCtxUc, uint64_t* OutOldCtxUc);
void PurgeCookieContexts(int64_t Cookie);
void ResetAll();
} // namespace CmKeyObjects

namespace CmCallbackManager {

constexpr NTSTATUS kStatusCallbackBypass = (NTSTATUS)0xC0000503L;

enum class CmPreKind {
    Proceed,
    Bypass,
    Error
};

struct CmInvokedSlot {
    int64_t Cookie = 0;
    uint64_t FunctionUc = 0;
    uint64_t ContextUc = 0;
    uint64_t CallContextUc = 0;
};

struct CmPreResult {
    CmPreKind Kind = CmPreKind::Proceed;
    NTSTATUS Status = 0;
    uint32_t PostNotifyClass = 0;
    uint64_t PreInfoUc = 0;
    uint64_t KeyObjUc = 0;
    std::vector<CmInvokedSlot> Invoked;

    bool ShouldAbort() const { return Kind != CmPreKind::Proceed; }
};

bool HasRegisteredCallbacks();
void RegisterExports();

// Full Pre + Post lifecycle helpers
CmPreResult NotifyPreCreateOrOpenKeyEx(bool IsCreate, const wchar_t* CompleteName, ACCESS_MASK DesiredAccess);
NTSTATUS NotifyPostCreateOrOpenKeyEx(CmPreResult& Pre, HANDLE KeyHandle, const std::wstring& NtPath, NTSTATUS OpStatus);

CmPreResult NotifyPreSetValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName,
    ULONG TitleIndex, ULONG Type, const void* HostData, ULONG DataSize);
NTSTATUS NotifyPostSetValueKey(CmPreResult& Pre, NTSTATUS OpStatus);

CmPreResult NotifyPreQueryValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName,
    ULONG InfoClass, uint64_t KeyValueInfoUc, ULONG Length, uint64_t ResultLengthUc);
NTSTATUS NotifyPostQueryValueKey(CmPreResult& Pre, NTSTATUS OpStatus);

CmPreResult NotifyPreDeleteValueKey(HANDLE KeyHandle, const std::wstring& NtPath, const std::wstring& ValueName);
NTSTATUS NotifyPostDeleteValueKey(CmPreResult& Pre, NTSTATUS OpStatus);

CmPreResult NotifyPreDeleteKey(HANDLE KeyHandle, const std::wstring& NtPath);
NTSTATUS NotifyPostDeleteKey(CmPreResult& Pre, NTSTATUS OpStatus);

CmPreResult NotifyPreKeyHandleClose(HANDLE KeyHandle, const std::wstring& NtPath);
NTSTATUS NotifyPostKeyHandleClose(CmPreResult& Pre, NTSTATUS OpStatus);

void ExportSnapshot(std::ostream& Out);
void ImportSnapshotRow(int64_t Cookie, uint64_t FunctionUc, uint64_t ContextUc, const std::string& HexAltitude);
void ResetAll();

} // namespace CmCallbackManager

namespace SeImageVerifyManager {
void ExportSnapshot(std::ostream& Out);
void ImportSnapshotRow(uint64_t Handle, uint32_t ImageType, uint32_t CallbackType, uint64_t CallbackRoutine, uint64_t CallbackContext);
void ResetAll();
uint32_t DispatchCallbacks(uc_engine* Uc, uint32_t ImageType, uint32_t VerificationLevel, const std::wstring& ImagePath);
} // namespace SeImageVerifyManager
