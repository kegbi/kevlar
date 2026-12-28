#include "include/common.h"
#include "api/ps/ci_hal_counters.h"
#include "api/ps/ci_policy.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_set>

namespace {

// Leaf mutex: never held across pool alloc/free or guest memory I/O.
std::mutex gHalCounterMu;
uint64_t gNextCounterHandle = 0x48434E5400000001ULL;
std::unordered_set<uint64_t> gCounterHandles;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

NTSTATUS h_CiValidateFileObject(
    PVOID FileObject,
    ULONG PolicyFlags,
    ULONG Reserved,
    PVOID PolicyInfo,
    PVOID TimeStampPolicyInfo,
    PVOID SigningTime,
    PVOID Hash,
    PULONG HashSize,
    PULONG HashAlgId) {
    uc_engine* Uc = CurrentUc();
    return CiPolicy::ValidateFileObject(
        Uc,
        (uint64_t)(uintptr_t)FileObject,
        PolicyFlags,
        Reserved,
        (uint64_t)(uintptr_t)PolicyInfo,
        (uint64_t)(uintptr_t)TimeStampPolicyInfo,
        (uint64_t)(uintptr_t)SigningTime,
        (uint64_t)(uintptr_t)Hash,
        (uint64_t)(uintptr_t)HashSize,
        (uint64_t)(uintptr_t)HashAlgId);
}

void h_CiFreePolicyInfo(PVOID PolicyInfo) {
    if (!PolicyInfo) return;
    uc_engine* Uc = CurrentUc();
    CiPolicy::FreePolicyInfo(Uc, (uint64_t)(uintptr_t)PolicyInfo);
}

static void WriteMinimalCiPolicyInfo(uc_engine* Uc, uint64_t PolicyInfoUc) {
    if (!Uc || !PolicyInfoUc) return;
    uint32_t CbSize = 0;
    if (auto* HostPi = (uint8_t*)UnicornMem::UcToHost(PolicyInfoUc)) {
        memcpy(&CbSize, HostPi, sizeof(CbSize));
        if (CbSize < 0x10 || CbSize > 0x200) CbSize = 0x38;
        memset(HostPi, 0, CbSize);
        memcpy(HostPi, &CbSize, sizeof(CbSize));
    } else {
        uint8_t Buf[0x38] = {};
        CbSize = 0x38;
        memcpy(Buf, &CbSize, sizeof(CbSize));
        UnicornMem::WriteGuestBytes(Uc, PolicyInfoUc, Buf, sizeof(Buf));
    }
}

NTSTATUS h_CiCheckSignedFile(
    PVOID DigestBuffer,
    ULONG DigestSize,
    ULONG DigestIdentifier,
    PVOID WinCert,
    ULONG SizeOfSecurityDirectory,
    PVOID PolicyInfoForSigner,
    PLARGE_INTEGER SigningTime,
    PVOID PolicyInfoForTimestampingAuthority) {
    (void)DigestBuffer; (void)DigestSize; (void)DigestIdentifier;
    (void)WinCert; (void)SizeOfSecurityDirectory;
    uc_engine* Uc = CurrentUc();
    WriteMinimalCiPolicyInfo(Uc, (uint64_t)(uintptr_t)PolicyInfoForSigner);
    if (PolicyInfoForTimestampingAuthority)
        WriteMinimalCiPolicyInfo(Uc, (uint64_t)(uintptr_t)PolicyInfoForTimestampingAuthority);
    if (SigningTime) {
        if (auto* HostTime = UcPtr(SigningTime))
            HostTime->QuadPart = 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_CiVerifyHashInCatalog(
    PVOID DigestBuffer,
    ULONG DigestSize,
    ULONG DigestIdentifier,
    ULONG AlwaysZero,
    ULONG SecureProcess,
    ULONG AcceptRoots,
    PVOID PolicyInfoForSigner,
    PUNICODE_STRING CatalogName,
    PLARGE_INTEGER SigningTime,
    PVOID PolicyInfoForTimestampingAuthority) {
    (void)DigestBuffer; (void)DigestSize; (void)DigestIdentifier;
    (void)AlwaysZero; (void)SecureProcess; (void)AcceptRoots; (void)CatalogName;
    uc_engine* Uc = CurrentUc();
    WriteMinimalCiPolicyInfo(Uc, (uint64_t)(uintptr_t)PolicyInfoForSigner);
    if (PolicyInfoForTimestampingAuthority)
        WriteMinimalCiPolicyInfo(Uc, (uint64_t)(uintptr_t)PolicyInfoForTimestampingAuthority);
    if (SigningTime) {
        if (auto* HostTime = UcPtr(SigningTime))
            HostTime->QuadPart = 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_HalAllocateHardwareCounters(
    PVOID GroupAffinities,
    ULONG GroupCount,
    PVOID ResourceList,
    PHANDLE CounterSetHandle) {
    (void)GroupAffinities;
    (void)GroupCount;
    (void)ResourceList;
    if (!CounterSetHandle) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> G(gHalCounterMu);
        Handle = gNextCounterHandle++;
        gCounterHandles.insert(Handle);
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)CounterSetHandle, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> G(gHalCounterMu);
        gCounterHandles.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_HalFreeHardwareCounters(HANDLE CounterSetHandle) {
    const uint64_t Handle = (uint64_t)(uintptr_t)CounterSetHandle;
    if (!Handle) return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    std::lock_guard<std::mutex> G(gHalCounterMu);
    return gCounterHandles.erase(Handle) ? STATUS_SUCCESS : (NTSTATUS)0xC0000008L;
}

void RegisterWithPrefixes(const char* Name, const char* Pfx1, const char* Pfx2, PVOID Fn) {
    Provider::AddFuncImpl(Name, Fn);
    Provider::AddFuncImpl((std::string(Pfx1) + Name).c_str(), Fn);
    Provider::AddFuncImpl((std::string(Pfx2) + Name).c_str(), Fn);
}

} // namespace

namespace CiHalCounters {

void RegisterExports() {
    RegisterWithPrefixes("CiValidateFileObject", "ci.dll!", "CI.dll!", h_CiValidateFileObject);
    RegisterWithPrefixes("CiFreePolicyInfo", "ci.dll!", "CI.dll!", h_CiFreePolicyInfo);
    RegisterWithPrefixes("CiCheckSignedFile", "ci.dll!", "CI.dll!", h_CiCheckSignedFile);
    RegisterWithPrefixes("CiVerifyHashInCatalog", "ci.dll!", "CI.dll!", h_CiVerifyHashInCatalog);
    RegisterWithPrefixes("HalAllocateHardwareCounters", "HAL.dll!", "hal.dll!", h_HalAllocateHardwareCounters);
    RegisterWithPrefixes("HalFreeHardwareCounters", "HAL.dll!", "hal.dll!", h_HalFreeHardwareCounters);
}

void ResetAll() {
    CiPolicy::Reset();
    std::lock_guard<std::mutex> G(gHalCounterMu);
    gCounterHandles.clear();
    gNextCounterHandle = 0x48434E5400000001ULL;
}

} // namespace CiHalCounters
