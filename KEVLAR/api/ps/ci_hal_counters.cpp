#include "include/common.h"
#include "api/ps/ci_hal_counters.h"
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
    ULONG Reserved,
    ULONG PolicyFlags,
    PVOID PolicyInfo,
    PVOID SigningTime,
    PVOID Hash,
    PULONG HashSize,
    PULONG HashAlgId) {
    (void)Reserved;
    (void)PolicyFlags;
    if (!FileObject) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return (NTSTATUS)0xC0000001L;

    if (PolicyInfo) {
        uint32_t Sz = 0;
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)PolicyInfo, &Sz, sizeof(Sz)) && Sz > sizeof(uint32_t) && Sz <= 0x200u) {
            std::vector<uint8_t> Zero(Sz - sizeof(uint32_t), 0u);
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)PolicyInfo + sizeof(uint32_t), Zero.data(), Zero.size());
        }
    }
    if (SigningTime) {
        uint64_t ZeroTime = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)SigningTime, &ZeroTime, sizeof(ZeroTime));
    }
    if (HashAlgId) {
        const uint32_t AlgSha256 = 0x800Cu; // CALG_SHA_256
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)HashAlgId, &AlgSha256, sizeof(AlgSha256));
    }
    if (Hash && HashSize) {
        uint32_t Cap = 0;
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)HashSize, &Cap, sizeof(Cap))) {
            const uint32_t DigestLen = 32u;
            if (Cap < DigestLen) {
                UnicornMem::WriteGuestBytes(Uc, (uint64_t)HashSize, &DigestLen, sizeof(DigestLen));
                return STATUS_BUFFER_TOO_SMALL;
            }
            uint8_t Digest[32] = {};
            const uint64_t FoVal = (uint64_t)FileObject;
            for (uint32_t I = 0; I < DigestLen; ++I) {
                Digest[I] = (uint8_t)(((FoVal >> ((I & 7u) * 8u)) ^ (I * 0x9Du + 0x5Au)) & 0xFFu);
            }
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)Hash, Digest, DigestLen);
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)HashSize, &DigestLen, sizeof(DigestLen));
        }
    }
    return STATUS_SUCCESS;
}

void h_CiFreePolicyInfo(PVOID PolicyInfo) {
    if (!PolicyInfo) return;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return;
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)PolicyInfo, &Sz, sizeof(Sz)) || Sz < sizeof(uint32_t) || Sz > 0x200u)
        return;
    // Zero embedded pointer slots safely after freeing any tracked pool pointers.
    if (Sz >= 0x28u) {
        uint64_t Ptrs[2] = {};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)PolicyInfo + 0x18u, Ptrs, sizeof(Ptrs))) {
            for (uint64_t P : Ptrs) {
                if (P && UnicornMem::IsTracked(P)) {
                    UnicornMem::FreePool(Uc, P);
                }
            }
        }
    }
    if (Sz > sizeof(uint32_t)) {
        std::vector<uint8_t> Zero(Sz - sizeof(uint32_t), 0u);
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)PolicyInfo + sizeof(uint32_t), Zero.data(), Zero.size());
    }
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
    RegisterWithPrefixes("HalAllocateHardwareCounters", "HAL.dll!", "hal.dll!", h_HalAllocateHardwareCounters);
    RegisterWithPrefixes("HalFreeHardwareCounters", "HAL.dll!", "hal.dll!", h_HalFreeHardwareCounters);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gHalCounterMu);
    gCounterHandles.clear();
    gNextCounterHandle = 0x48434E5400000001ULL;
}

} // namespace CiHalCounters
