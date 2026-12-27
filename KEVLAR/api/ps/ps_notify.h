#pragma once

#include "include/common.h"
#include <iosfwd>
#include <string>

namespace PsNotifyManager {

bool HasProcessNotifyRoutines();
bool HasThreadNotifyRoutines();
bool HasLoadImageNotifyRoutines();

NTSTATUS DispatchProcessNotify(
    uint64_t EprocessUc,
    uint64_t ParentPid,
    uint64_t Pid,
    bool Create,
    uint64_t CreateNotifyInfoUc = 0,
    uint64_t SkipExplicitCallbackUc = 0);

void DispatchThreadNotify(
    uint64_t ProcessId,
    uint64_t ThreadId,
    bool Create,
    bool IsSystemThread);

void DispatchLoadImageNotify(
    const std::wstring& FullImageName,
    uint64_t ProcessId,
    uint64_t ImageBase,
    uint64_t ImageSize,
    bool SystemModeImage);

void ExportSnapshot(std::ostream& Out);
void ImportSnapshotRow(const std::string& Kind, uint64_t RoutineUc, uint64_t Meta);
void ResetAll();

} // namespace PsNotifyManager

NTSTATUS h_PsSetCreateProcessNotifyRoutine(PVOID NotifyRoutine, BOOLEAN Remove);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, BOOLEAN Remove);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx2(uint32_t NotifyType, PVOID NotifyInformation, BOOLEAN Remove);
NTSTATUS h_PspSetCreateProcessNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags);

NTSTATUS h_PsSetCreateThreadNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsSetCreateThreadNotifyRoutineEx(uint32_t NotifyType, PVOID NotifyInformation);
NTSTATUS h_PspSetCreateThreadNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags);
NTSTATUS h_PsRemoveCreateThreadNotifyRoutine(PVOID NotifyRoutine);

NTSTATUS h_PsSetLoadImageNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsSetLoadImageNotifyRoutineEx(PVOID NotifyRoutine, uint64_t Flags);
NTSTATUS h_PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine);
