#pragma once
#include "include/common.h"
#include <iosfwd>

BOOLEAN h_KeSetTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, _KDPC* Dpc);
void h_KeInitializeTimer(_KTIMER* Timer);
BOOLEAN h_KeCancelTimer(_KTIMER* Timer);
BOOLEAN h_KeReadStateTimer(_KTIMER* timer);
void h_KeInitializeDpc(PVOID Dpc, PVOID DeferredRoutine, PVOID DeferredContext);
BOOLEAN h_KeInsertQueueDpc(_KDPC* Dpc, PVOID SystemArgument1, PVOID SystemArgument2);
void h_KeFlushQueuedDpcs();
BOOLEAN h_KeRemoveQueueDpc(_KDPC* Dpc);
void h_KeSetImportanceDpc(_KDPC* Dpc, uint32_t Importance);
void h_KeSetTargetProcessorDpc(_KDPC* Dpc, CCHAR Number);
NTSTATUS h_KeSetTargetProcessorDpcEx(_KDPC* Dpc, PVOID ProcNumber);
void h_KeInitializeTimerEx(_KTIMER* Timer, uint32_t Type);
BOOLEAN h_KeSetTimerEx(_KTIMER* Timer, LARGE_INTEGER DueTime, LONG Period, _KDPC* Dpc);
BOOLEAN KeSetTimerEx100Ns(_KTIMER* Timer, LARGE_INTEGER DueTime, int64_t Period100Ns, _KDPC* Dpc);
void KeDestroyTimerWin32Event(_KTIMER* Timer);
BOOLEAN h_KeSetCoalescableTimer(_KTIMER* Timer, LARGE_INTEGER DueTime, ULONG Period, ULONG TolerableDelay, _KDPC* Dpc);
bool KeHasActiveVirtualTimers();
bool KeHasQueuedOrRunningDpcs();
void KeNotifyTimerVirtualClockAdvanced();
void KeDrainDueTimersOnClockAdvance(DWORD MaxWaitMs = 250);
void KeDrainAllTimersAndDpcs(DWORD MaxWaitMs = 2000);
void KeExportTimerSnapshot(std::ostream& Out);
void KeImportTimerSnapshotRow(uint64_t TimerUc, uint64_t DpcUc, uint32_t IsSysTime, int64_t VirtDeadline100Ns, int64_t Period100Ns);
