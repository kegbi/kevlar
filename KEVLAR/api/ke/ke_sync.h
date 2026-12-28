#pragma once
#include "include/common.h"

UCHAR h_KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock);
void h_KeReleaseSpinLock(PKSPIN_LOCK SpinLock, UCHAR NewIrql);
void h_KeInitializeSpinLock(PKSPIN_LOCK SpinLock);
UCHAR h_KeAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock);
void h_KeReleaseSpinLockFromDpcLevel(PKSPIN_LOCK SpinLock);
BOOLEAN h_KeTestSpinLock(PKSPIN_LOCK SpinLock);
BOOLEAN h_KeTryToAcquireSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock);
void h_KeAcquireInStackQueuedSpinLock(PKSPIN_LOCK SpinLock, PVOID LockHandle);
void h_KeAcquireInStackQueuedSpinLockAtDpcLevel(PKSPIN_LOCK SpinLock, PVOID LockHandle);
void h_KeReleaseInStackQueuedSpinLock(PVOID LockHandle);
void h_KeReleaseInStackQueuedSpinLockFromDpcLevel(PVOID LockHandle);
UCHAR h_KeAcquireQueuedSpinLock(ULONG Number);
void h_KeReleaseQueuedSpinLock(ULONG Number, UCHAR OldIrql);
BOOLEAN h_KeTryToAcquireQueuedSpinLock(ULONG Number, UCHAR* OldIrql);
void h_KeInitializeMutex(PVOID Mutex, ULONG Level);
void h_KeInitializeMutant(PVOID Mutant, BOOLEAN InitialOwner);
LONG h_KeReleaseMutex(PVOID Mutex, BOOLEAN Wait);
LONG h_KeReleaseMutant(PVOID Mutant, LONG Increment, BOOLEAN Abandoned, BOOLEAN Wait);
LONG h_KeReadStateMutex(PVOID Mutex);
void h_KeInitializeGuardedMutex(_KGUARDED_MUTEX* Mutex);
void h_KeAcquireGuardedMutex(_KGUARDED_MUTEX* Mutex);
BOOLEAN h_KeTryToAcquireGuardedMutex(_KGUARDED_MUTEX* Mutex);
void h_KeReleaseGuardedMutex(_KGUARDED_MUTEX* Mutex);
void h_KeAcquireGuardedMutexUnsafe(_KGUARDED_MUTEX* Mutex);
void h_KeReleaseGuardedMutexUnsafe(_KGUARDED_MUTEX* Mutex);
void h_KeEnterCriticalRegion();
void h_KeLeaveCriticalRegion();
void h_KeEnterGuardedRegion();
void h_KeLeaveGuardedRegion();
void h_KeLeaveCriticalRegionThread(_KTHREAD* A1);
void h_KeInitializeSemaphore(PVOID Semaphore, LONG Count, LONG Limit);
LONG h_KeReleaseSemaphore(PVOID Semaphore, LONG Increment, LONG Adjustment, BOOLEAN Wait);
LONG h_KeReadStateSemaphore(PVOID Semaphore);
ULONG h_KeCapturePersistentThreadState(
    PVOID Context,
    PVOID Thread,
    ULONG BugCheckCode,
    ULONG_PTR BugCheckParameter1,
    ULONG_PTR BugCheckParameter2,
    ULONG_PTR BugCheckParameter3,
    ULONG_PTR BugCheckParameter4,
    PVOID DumpHeader);
bool KeOnDispatcherObjectAcquired(uint64_t ObjectUc, bool WasAbandoned = false);
void KeAbandonThreadMutants(uint64_t ExitingEthreadUc);
void h_KeGenericCallDpc(PVOID Routine, PVOID Context);
void h_KeSignalCallDpcDone(PVOID SystemArgument1);
BOOLEAN h_KeSignalCallDpcSynchronize(PVOID SystemArgument2);
