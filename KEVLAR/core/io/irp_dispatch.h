#pragma once

#include <windows.h>
#include <cstdint>
#include <condition_variable>
#include <unordered_map>
#include <mutex>
#include "core/io/io_manager.h"
#include "include/ntoskrnl_struct.h"

#define KEVLAR_STATUS_INTERNAL_ERROR ((NTSTATUS)0xC00000E5L)

extern std::unordered_map<uint64_t, IoManager::IrpCompletionInfo> CompletionMap;
extern std::mutex CompletionLock;
extern std::condition_variable CompletionCancelCv;

struct ThreadContext;

uint64_t ReadDispatchRoutine(_DRIVER_OBJECT* DrvObjHost, UCHAR MajorFunction);
bool ResolveTopStackDispatch(
    uint64_t BaseDeviceObjUcAddr,
    UCHAR MajorFunction,
    uint64_t& OutTopDevUc,
    CCHAR& OutStackSize,
    uint64_t& OutDispatchAddr,
    NTSTATUS& OutFailStatus);
void CompletionMapInsert(
    uint64_t IrpUcAddr,
    HANDLE Event,
    const IoManager::DetachedAsyncIrpResources* Candidate = nullptr);
void CompletionMapRemove(uint64_t IrpUcAddr);
bool CompletionMapRead(uint64_t IrpUcAddr, NTSTATUS* OutStatus, ULONG_PTR* OutInfo);
void WaitForIrpDispatchCompletion(
    uint64_t IrpUcAddr,
    HANDLE CompletionEvent,
    ThreadContext* DispatchThread,
    DWORD TimeoutMs,
    IoManager::DispatchResult& Result,
    const IoManager::DetachedAsyncIrpResources* DetachCandidate = nullptr);
