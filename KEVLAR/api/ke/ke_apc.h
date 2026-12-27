#pragma once
#include "include/common.h"

#ifndef STATUS_USER_APC
#define STATUS_USER_APC ((NTSTATUS)0x000000C0L)
#endif
#ifndef STATUS_ALERTED
#define STATUS_ALERTED ((NTSTATUS)0x00000101L)
#endif

void h_KeInitializeApc(
    _KAPC* Apc,
    _KTHREAD* Thread,
    uint8_t Environment,
    void* KernelRoutine,
    void* RundownRoutine,
    void* NormalRoutine,
    uint8_t ApcMode,
    void* NormalContext);

BOOLEAN h_KeInsertQueueApc(
    _KAPC* Apc,
    void* SystemArgument1,
    void* SystemArgument2,
    uint8_t Increment);

BOOLEAN h_KeRemoveQueueApc(_KAPC* Apc);
PVOID h_KeFlushQueueApc(_KTHREAD* Thread, uint8_t ApcMode);

BOOLEAN h_KeTestAlertThread(uint8_t AlertMode);
BOOLEAN h_KeAlertThread(void* Thread, uint8_t AlertMode);
NTSTATUS h_ZwAlertThread(HANDLE ThreadHandle);

NTSTATUS h_ZwDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval);
NTSTATUS h_ZwWaitForMultipleObjects(
    ULONG ObjectCount,
    HANDLE* ObjectsArray,
    uint32_t WaitType,
    BOOLEAN Alertable,
    PLARGE_INTEGER TimeOut);

// Fast lock-free check used in OnBatchBlock to avoid lock traffic when no kernel APCs are queued.
bool KeHasPendingKernelApcsFast();

// Drain all currently unmasked Special & Normal Kernel APCs queued for the executing thread.
bool KeDeliverPendingApcsForCurrentThread();

// Signal a remote thread's APC wake event if unmasking (e.g. KeLeaveCriticalRegionThread) made queued kernel APCs deliverable.
void KeNotifyThreadApcUnmasked(uint64_t ThreadUc);

// Register/obtain the current thread's Win32 APC/alert wakeup event for alertable or APC-interruptible waits.
HANDLE KeGetCurrentThreadApcWakeEvent();

// Begin/end an active wait scope on the current thread and service any pending APCs or alertable break conditions.
struct KeScopedThreadWait {
    uint64_t ThreadUc = 0;
    uint8_t WaitMode = 0;
    bool Alertable = false;
    KeScopedThreadWait(uint8_t Mode, BOOLEAN IsAlertable);
    ~KeScopedThreadWait();
};

// Drains deliverable kernel APCs; if Alertable (or User APC break), returns true and sets OutBreakStatus
// (STATUS_ALERTED = 0x101 or STATUS_USER_APC = 0xC0). Also updates the thread's WakeEvent signal state.
bool KeServiceWaitApcsAndAlerts(uint8_t WaitMode, BOOLEAN Alertable, NTSTATUS& OutBreakStatus);

// Drain and invoke RundownRoutine on all queued APCs for an exiting thread, disabling further APC queueing.
void KeRundownThreadApcs(uint64_t ExitingEthreadUc);

// Reset all APC queues and close Win32 wakeup events during emulator shutdown or snapshot reset.
void KeResetApcSubsystem();
