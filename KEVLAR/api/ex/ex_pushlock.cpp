#include "include/common.h"
#include "ex_pushlock.h"
#include "api/ex/ex_sync.h"
#include "api/ke/ke_sync.h"
#include "host/providers/provider.h"

static __int64 h_ExTimedWaitForUnblockPushLock(volatile __int64* A1, char* A2, LARGE_INTEGER* A3) {
    auto HostA2 = A2 ? (char*)UcPtr(A2) : nullptr;
    if (!HostA2) return STATUS_INVALID_PARAMETER;
    volatile long* V3 = (volatile long*)(HostA2 + 52);

    *reinterpret_cast<WORD*>(HostA2) = 0;
    *reinterpret_cast<DWORD*>(HostA2 + 4) = 0;
    *reinterpret_cast<uint64_t*>(HostA2 + 16) = (uint64_t)((uintptr_t)A2 + 8);
    *reinterpret_cast<uint64_t*>(HostA2 + 8) = (uint64_t)((uintptr_t)A2 + 8);
    HostA2[2] = 6;

    if (_interlockedbittestandreset(V3, 1u)) {
        unsigned int V9 = (unsigned int)h_KeWaitForSingleObject(A2, (void*)31, nullptr, 0, A3);
        if (V9)
            h_ExpUnblockPushLock(A1, A2, 1);
        return (NTSTATUS)V9;
    }
    return 0;
}

int h_ExpUnblockPushLock(volatile __int64* A1, void* A2, char A3) {
    char V3 = 0;
    __int64 V4;
    unsigned int CurrentPrcbLower = 2;
    unsigned __int8 CurrentIrql = 2;
    (void)CurrentIrql;

    auto HostA1 = A1 ? (volatile __int64*)UcPtr((volatile __int64*)A1) : nullptr;
    if (!HostA1) return 0;
    V4 = _InterlockedExchange64(HostA1, 0);

    if (V4) {
        char* HostV4 = (char*)UnicornMem::ResolveGuestToHost((uint64_t)V4);
        if (HostV4 && *(__int64*)(HostV4 + 24)) {
            CurrentIrql = 0;
        }
        int WalkGuard = 0;
        do {
            __int64 V10 = HostV4 ? *(__int64*)(HostV4 + 24) : 0;
            if ((void*)(uintptr_t)V4 == A2)
                V3 = 1;
            if (HostV4 && !_interlockedbittestandreset((volatile long*)(HostV4 + 52), 1u))
                CurrentPrcbLower = (unsigned int)h_KeSetEvent((_KEVENT*)(uintptr_t)V4, 1, 0);
            V4 = V10;
            HostV4 = V4 ? (char*)UnicornMem::ResolveGuestToHost((uint64_t)V4) : nullptr;
        } while (V4 && ++WalkGuard < 4096 && !KevlarGlobal::StopRequested);
    }

    if (A2 && !V3) {
        if (A3)
            CurrentPrcbLower = (unsigned int)h_KeWaitForSingleObject(A2, (void*)31, nullptr, 0, nullptr);
        else
            CurrentPrcbLower = (unsigned int)h_ExTimedWaitForUnblockPushLock(A1, (char*)A2, nullptr);
    }

    return (int)CurrentPrcbLower;
}

int h_ExfUnblockPushLock(volatile __int64* A1, void* A2) {
    return h_ExpUnblockPushLock(A1, A2, 0);
}

static __int64 h_ExpLookupHandleTableEntry(__int64 A1Uc, __int64 A2) {
    auto HostA1 = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)A1Uc);
    if (!HostA1) return 0;

    unsigned __int64 V2 = (unsigned __int64)A2 & 0xFFFFFFFFFFFFFFFCULL;
    unsigned int Limit = *(const unsigned int*)HostA1;
    if (V2 >= (unsigned __int64)Limit) return 0;

    uint64_t TableCode = *(const uint64_t*)(HostA1 + 8);
    uint64_t TableBase = TableCode & ~3ULL;
    if (!TableBase) return 0;

    if ((TableCode & 3ULL) == 1ULL) {
        auto L1 = (const uint64_t*)UnicornMem::ResolveGuestToHost(TableBase + 8ULL * (V2 >> 10));
        if (!L1 || !*L1) return 0;
        return (__int64)(*L1 + 4ULL * (V2 & 0x3FFULL));
    }
    if ((TableCode & 3ULL) != 0ULL) {
        auto L2 = (const uint64_t*)UnicornMem::ResolveGuestToHost(TableBase + 8ULL * (V2 >> 19));
        if (!L2 || !*L2) return 0;
        auto L1 = (const uint64_t*)UnicornMem::ResolveGuestToHost(*L2 + 8ULL * ((V2 >> 10) & 0x1FFULL));
        if (!L1 || !*L1) return 0;
        return (__int64)(*L1 + 4ULL * (V2 & 0x3FFULL));
    }
    return (__int64)(TableBase + 4ULL * V2);
}

static __int64 h_ExpGetNextHandleTableEntry(__int64 A1Uc, __int64 A2Uc, __int64* A3Host) {
    auto HostA1 = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)A1Uc);
    if (!HostA1 || !A3Host) return 0;
    const uint64_t Limit = *(const uint32_t*)HostA1;

    __int64 V4 = 0;
    if (A2Uc) {
        __int64 V6 = *A3Host + 4;
        if ((uint64_t)V6 >= Limit) return 0;
        if (((uint64_t)V6 ^ (uint64_t)*A3Host) < 0x400ULL) {
            *A3Host = V6;
            return A2Uc + 16;
        }
        // Crossed 4 KB sub-table boundary (0x400 handles = 256 16-byte entries): skip slot 0 page-header entry.
        V4 = *A3Host + 8;
    } else {
        V4 = 4;
    }
    if ((uint64_t)V4 >= Limit) return 0;
    __int64 V5 = h_ExpLookupHandleTableEntry(A1Uc, V4);
    *A3Host = V4;
    return V5;
}

void h_ExUnlockHandleTableEntry(PVOID HandleTable, PVOID HandleTableEntry) {
    (void)HandleTable;
    if (!HandleTableEntry) return;
    if (auto* EntryHost = (volatile LONG64*)UnicornMem::ResolveGuestToHost((uint64_t)HandleTableEntry)) {
        _InterlockedOr64(EntryHost, 1LL);
    }
}

static unsigned char h_InvokeEnumCallback(
    uint64_t CbUcAddr, __int64 A1Uc, __int64 EntryUc, __int64 HandleVal, __int64 A3Uc)
{
    if (!CbUcAddr || KevlarGlobal::StopRequested)
        return 0;
    uc_engine* CallerUc = UnicornThread::GetCurrentEngine();
    if (!CallerUc) CallerUc = UnicornEmu::PrimaryEngine;
    uint8_t CurIrql = UnicornEmu::GetEngineIrql(CallerUc);
    uint64_t Result = 0;
    if (!UnicornEmu::InvokeGuestFunction(
            CbUcAddr,
            (uint64_t)A1Uc,
            (uint64_t)EntryUc,
            (uint64_t)HandleVal,
            (uint64_t)A3Uc,
            4,
            &Result,
            CurIrql)) {
        return 0;
    }
    return (unsigned char)(Result & 0xFFULL);
}

__int64 h_ExEnumHandleTable(
    __int64 A1Uc,
    __int64 (__fastcall *A2CbUc)(__int64, signed __int64*, uint64_t, __int64),
    __int64 A3Uc,
    uint64_t* A4Uc)
{
    if (!A1Uc || !A2CbUc)
        return 0;

    h_KeEnterCriticalRegion();

    unsigned char V5 = 0;
    __int64 V15[7] = {};
    __int64 NextEntryUc = h_ExpGetNextHandleTableEntry(A1Uc, 0, V15);

    while (NextEntryUc && !KevlarGlobal::StopRequested) {
        auto* EntryHost = (volatile LONG64*)UnicornMem::ResolveGuestToHost((uint64_t)NextEntryUc);
        if (!EntryHost)
            break;

        bool Locked = false;
        LONG64 LockedVal = 0;
        for (int Spin = 0; Spin < 4096 && !KevlarGlobal::StopRequested; ++Spin) {
            _m_prefetchw((const void*)EntryHost);
            LONG64 V11 = *EntryHost;
            if ((V11 & 1LL) == 0) {
                if (V11 == 0) {
                    break; // Free / empty handle slot
                }
                _mm_pause();
                continue;
            }
            if (((uint64_t)V11 & ~0x1FFFFULL) == 0ULL) {
                break; // Unlocked empty/free slot (null ObjectPointerBits)
            }
            if (_InterlockedCompareExchange64(EntryHost, V11 - 1LL, V11) == V11) {
                Locked = true;
                LockedVal = V11 - 1LL;
                break;
            }
        }

        if (KevlarGlobal::StopRequested)
            break;

        if (Locked) {
            (void)LockedVal;
            __int64 HandleVal = V15[0];
            V5 = h_InvokeEnumCallback((uint64_t)A2CbUc, A1Uc, NextEntryUc, HandleVal, A3Uc);
            // If callback did not unlock via ExUnlockHandleTableEntry (Windows 7 style), restore unlock bit 0.
            LONG64 PostVal = *EntryHost;
            if (PostVal != 0 && (PostVal & 1LL) == 0) {
                _InterlockedOr64(EntryHost, 1LL);
            }
            if (V5) {
                if (A4Uc) {
                    if (auto* HostOutHandle = UcPtr(A4Uc)) {
                        *HostOutHandle = (uint64_t)HandleVal;
                    }
                }
                break;
            }
        }

        NextEntryUc = h_ExpGetNextHandleTableEntry(A1Uc, NextEntryUc, V15);
    }

    h_KeLeaveCriticalRegion();
    return V5;
}

namespace {

BOOLEAN h_ExTryAcquirePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    if (!PushLock || (((uint64_t)PushLock & 7ULL) != 0ULL)) return FALSE;
    auto* HostLock = reinterpret_cast<volatile LONG64*>(
        UnicornMem::ResolveGuestToHost((uint64_t)PushLock));
    if (!HostLock) return FALSE;
    LONG64 Cur = *HostLock;
    if ((Cur & 1LL) != 0LL) return FALSE;
    return (_InterlockedCompareExchange64(HostLock, 1LL, Cur) == Cur) ? TRUE : FALSE;
}

BOOLEAN h_ExTryAcquirePushLockSharedEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    if (!PushLock || (((uint64_t)PushLock & 7ULL) != 0ULL)) return FALSE;
    auto* HostLock = reinterpret_cast<volatile LONG64*>(
        UnicornMem::ResolveGuestToHost((uint64_t)PushLock));
    if (!HostLock) return FALSE;
    for (;;) {
        LONG64 Cur = *HostLock;
        if ((Cur & 3LL) == 0LL || ((Cur & 2LL) == 0LL && (Cur & ~0xFULL) != 0LL)) {
            LONG64 Next = static_cast<LONG64>((static_cast<uint64_t>(Cur) & ~0xFULL) + 0x10ULL) | 1LL;
            if (_InterlockedCompareExchange64(HostLock, Next, Cur) == Cur) {
                return TRUE;
            }
            continue;
        }
        return FALSE;
    }
}

void h_ExReleasePushLockEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_ExfReleasePushLock(PushLock);
}

void h_ExAcquirePushLockExclusive(volatile uint64_t* PushLock) {
    h_ExfAcquirePushLockExclusive(PushLock);
}

void h_ExAcquirePushLockShared(volatile uint64_t* PushLock) {
    h_ExfAcquirePushLockShared(PushLock);
}

void h_ExReleasePushLockExclusive(volatile uint64_t* PushLock) {
    h_ExfReleasePushLockExclusive(PushLock);
}

void h_ExReleasePushLockShared(volatile uint64_t* PushLock) {
    h_ExfReleasePushLockShared(PushLock);
}

void h_ExReleasePushLock(volatile uint64_t* PushLock) {
    h_ExfReleasePushLock(PushLock);
}

BOOLEAN h_ExfTryAcquirePushLockExclusive(volatile uint64_t* PushLock) {
    return h_ExTryAcquirePushLockExclusiveEx(PushLock, 0u);
}

BOOLEAN h_ExfTryAcquirePushLockShared(volatile uint64_t* PushLock) {
    return h_ExTryAcquirePushLockSharedEx(PushLock, 0u);
}

} // namespace

void ExPushLockExRegisterExports() {
    Provider::AddFuncImpl("ExTryAcquirePushLockExclusiveEx", h_ExTryAcquirePushLockExclusiveEx);
    Provider::AddFuncImpl("ExTryAcquirePushLockSharedEx", h_ExTryAcquirePushLockSharedEx);
    Provider::AddFuncImpl("ExReleasePushLockEx", h_ExReleasePushLockEx);
    Provider::AddFuncImpl("ExAcquirePushLockExclusive", h_ExAcquirePushLockExclusive);
    Provider::AddFuncImpl("ExAcquirePushLockShared", h_ExAcquirePushLockShared);
    Provider::AddFuncImpl("ExReleasePushLockExclusive", h_ExReleasePushLockExclusive);
    Provider::AddFuncImpl("ExReleasePushLockShared", h_ExReleasePushLockShared);
    Provider::AddFuncImpl("ExReleasePushLock", h_ExReleasePushLock);
    Provider::AddFuncImpl("ExfTryAcquirePushLockExclusive", h_ExfTryAcquirePushLockExclusive);
    Provider::AddFuncImpl("ExfTryAcquirePushLockShared", h_ExfTryAcquirePushLockShared);
}
