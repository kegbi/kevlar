#pragma once

#include <windows.h>
#include <cstdint>
#include <unicorn/unicorn.h>
#include <unordered_map>
#include <mutex>

namespace KevlarIoctlFraming {
struct XxteaSeedConfig;
}

namespace IoManager {

struct AsyncGuestIoParams {
    bool AllowPendingReturn = false;
    uint64_t OriginatingThreadUc = 0;
    uint64_t CallerOutputGuestVa = 0;
    ULONG CallerOutputLength = 0;
    uint64_t CallerIosbGuestVa = 0;
    HANDLE CallerEvent = nullptr;
    uint64_t ApcRoutineUc = 0;
    uint64_t ApcContextUc = 0;
    LONGLONG BaseByteOffset = 0;
    bool UpdateFileOffsetOnComplete = false;
    UCHAR MajorFunction = 0x0Eu;
};

struct DetachedAsyncIrpResources {
    uint64_t IrpUcAddr = 0;
    uint64_t FileObjUcAddr = 0;
    UCHAR MajorFunction = 0;
    ULONG IoMethod = 0;
    uint64_t SystemBufferUcAddr = 0;
    uint64_t OutputBufUcAddr = 0;
    uint64_t InputBufUcAddr = 0;
    void* DirectMdlUc = nullptr;
    void* NeitherSharedHost = nullptr;
    void* NeitherInputHost = nullptr;
    void* NeitherOutputHost = nullptr;
    AsyncGuestIoParams Async{};
};

struct IrpCompletionInfo {
    HANDLE Event = nullptr;
    NTSTATUS Status = 0;
    ULONG_PTR Information = 0;
    bool Completed = false;
    bool HasCandidate = false;
    bool DetachedAsync = false;
    bool DeferredAsyncFree = false;
    uint32_t ActiveCancelWaiters = 0;
    DetachedAsyncIrpResources Detached{};
};

void Initialize();
void Shutdown();
void ResetAsyncPendingState();

void SignalCompletion(uint64_t IrpUcAddr, NTSTATUS Status, ULONG_PTR Information);

uint64_t AllocateIrp(uc_engine* Uc, CCHAR StackSize);
void FreeIrp(uint64_t IrpUcAddr);

uint64_t AllocateFileObject(uc_engine* Uc, uint64_t DeviceObjUcAddr);
void FreeFileObject(uint64_t FileObjUcAddr);

struct DispatchResult {
    NTSTATUS Status;
    ULONG_PTR Information;
    bool TimedOut;
    bool PendingDetached;
};

void ResetCallerIoEvent(HANDLE Event);
void WriteGuestIoStatusBlock(uint64_t IosbGuestVa, NTSTATUS Status, ULONG_PTR Info);
void DeliverGuestIoCompletionNotification(
    HANDLE Event,
    PVOID ApcRoutine,
    PVOID ApcContext,
    PVOID IoStatusBlock,
    uint64_t TargetThreadUc = 0);
void FinalizeDetachedAsyncIrp(
    const DetachedAsyncIrpResources& Detached,
    NTSTATUS Status,
    ULONG_PTR Information,
    bool FreeMemory = true);
void FreeDetachedAsyncIrpResources(const DetachedAsyncIrpResources& Detached);
uint32_t CancelPendingAsyncIrpsForFileObject(
    uint64_t FileObjUcAddr,
    uint64_t FilterOriginThreadUc = 0,
    uint64_t FilterIosbGuestVa = 0,
    bool* OutMatchedAny = nullptr);

DispatchResult DispatchCreate(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr);
DispatchResult DispatchClose(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr);
DispatchResult DispatchCleanup(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr);
DispatchResult DispatchShutdown(uint64_t DeviceObjUcAddr);
DispatchResult DispatchDeviceIoControl(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    ULONG IoControlCode,
    void* InputBuffer, ULONG InputLength,
    void* OutputBuffer, ULONG OutputLength,
    ULONG* BytesReturned,
    const AsyncGuestIoParams* AsyncParams = nullptr);
DispatchResult DispatchDeviceIoControlEx(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    ULONG IoControlCode,
    void* InputBuffer, ULONG InputLength,
    void* OutputBuffer, ULONG OutputLength,
    ULONG* BytesReturned,
    bool InPlaceNeither,
    uint64_t* OutBufferUcAddr,
    ULONG XxteaBytes = 0,
    ULONG XxteaRounds = 0,
    const KevlarIoctlFraming::XxteaSeedConfig* XxteaSeed = nullptr,
    const AsyncGuestIoParams* AsyncParams = nullptr);
DispatchResult DispatchWrite(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* WriteBuffer, ULONG WriteLength,
    LONGLONG WriteOffset, ULONG* BytesWritten, ULONG Key = 0,
    const AsyncGuestIoParams* AsyncParams = nullptr);
DispatchResult DispatchRead(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* ReadBuffer, ULONG ReadLength,
    LONGLONG ReadOffset, ULONG* BytesRead, ULONG Key = 0,
    const AsyncGuestIoParams* AsyncParams = nullptr);

}
