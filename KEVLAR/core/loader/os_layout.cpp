#include "core/loader/os_layout.h"
#include "host/config/kevlar_telemetry.h"

namespace OsLayout {

namespace {

// Windows 10 20H1-22H2 / Windows 11 21H2 (matches ntoskrnl_struct.h)
constexpr KernelOffsets kWin10Layout = {
    0u,
    "win10-19041+",
    // _EPROCESS
    0x440u, // UniqueProcessId
    0x448u, // ActiveProcessLinks
    0x468u, // CreateTime
    0x4b8u, // Token
    0x520u, // SectionBaseAddress
    0x540u, // InheritedFromUniqueProcessId
    0x548u, // OwnerProcessId
    0x550u, // Peb
    0x578u, // DebugPort
    0x580u, // WoW64Process
    0x5a8u, // ImageFileName
    0x5e0u, // ThreadListHead
    0x5f0u, // ActiveThreads
    0x87au, // Protection
    // _ETHREAD
    0x450u, // StartAddress
    0x478u, // Cid
    0x4d0u, // Win32StartAddress
    0x4e8u, // ThreadListEntry
    // _KPRCB
    0x780u, // LockQueue
    true,
};

// Windows 11 22H2-23H2 (22621 / 22631)
constexpr KernelOffsets kWin11_22H2Layout = {
    22621u,
    "win11-22621+",
    // _EPROCESS (same core offsets as 19041+/22000+)
    0x440u, // UniqueProcessId
    0x448u, // ActiveProcessLinks
    0x468u, // CreateTime
    0x4b8u, // Token
    0x520u, // SectionBaseAddress
    0x540u, // InheritedFromUniqueProcessId
    0x548u, // OwnerProcessId
    0x550u, // Peb
    0x578u, // DebugPort
    0x580u, // WoW64Process
    0x5a8u, // ImageFileName
    0x5e0u, // ThreadListHead
    0x5f0u, // ActiveThreads
    0x87au, // Protection
    // _ETHREAD (shifted +0x50 in 22621+)
    0x4a0u, // StartAddress
    0x4c8u, // Cid
    0x520u, // Win32StartAddress
    0x538u, // ThreadListEntry
    // _KPRCB
    0x780u, // LockQueue
    true,
};

// Windows 11 24H2+ (26100+, verified from host ntkrnlmp.pdb via pdb_layout.exe)
constexpr KernelOffsets kWin11_24H2Layout = {
    26100u,
    "win11-26100+",
    // _EPROCESS
    0x1d0u, // UniqueProcessId
    0x1d8u, // ActiveProcessLinks
    0x1f8u, // CreateTime
    0x248u, // Token
    0x2b0u, // SectionBaseAddress
    0x2d0u, // InheritedFromUniqueProcessId
    0x2d8u, // OwnerProcessId
    0x2e0u, // Peb
    0x308u, // DebugPort
    0x310u, // WoW64Process
    0x338u, // ImageFileName
    0x370u, // ThreadListHead
    0x380u, // ActiveThreads
    0x5fau, // Protection
    // _ETHREAD
    0x4e0u, // StartAddress
    0x508u, // Cid
    0x560u, // Win32StartAddress
    0x578u, // ThreadListEntry
    // _KPRCB
    0x6f0u, // LockQueue
    false,
};

} // namespace

const KernelOffsets& GetKernelOffsetsForBuild(uint32_t Build) {
    if (Build >= 26100u) return kWin11_24H2Layout;
    if (Build >= 22621u) return kWin11_22H2Layout;
    return kWin10Layout;
}

const KernelOffsets& GetActiveKernelOffsets() {
    return GetKernelOffsetsForBuild(KevlarTelemetry::GetEffectiveOsVersion().Build);
}

void InitKprcbLockQueue(void* KpcrHostBase, uint64_t LockQueueWordsBaseUc) {
    if (!KpcrHostBase || !LockQueueWordsBaseUc) return;
    struct GuestSpinLockQueue {
        uint64_t Next;
        uint64_t Lock;
    };
    constexpr uint32_t kNumQueueLocks = 17u;
    const uint32_t BaseOff = 0x180u + GetActiveKernelOffsets().KprcbLockQueue;
    if (BaseOff + kNumQueueLocks * sizeof(GuestSpinLockQueue) > 0x10000u) return;
    auto* Slots = (GuestSpinLockQueue*)((uint8_t*)KpcrHostBase + BaseOff);
    for (uint32_t I = 0; I < kNumQueueLocks; ++I) {
        Slots[I].Next = 0;
        Slots[I].Lock = LockQueueWordsBaseUc + (uint64_t)I * sizeof(uint64_t);
    }
}

} // namespace OsLayout
