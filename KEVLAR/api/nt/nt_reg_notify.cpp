#include "include/common.h"
#include "api/nt/nt_reg_notify.h"
#include "core/io/io_manager.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/registry/virtual_fs.h"
#include "host/config/config.h"
#include "host/providers/provider.h"

#include <chrono>
#include <condition_variable>
#include <cwctype>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr NTSTATUS kStatusPending = (NTSTATUS)0x00000103L;
constexpr NTSTATUS kStatusNotifyCleanup = (NTSTATUS)0x0000010BL;
constexpr NTSTATUS kStatusInvalidHandle = (NTSTATUS)0xC0000008L;
constexpr NTSTATUS kStatusInvalidParameter = (NTSTATUS)0xC000000DL;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusKeyDeleted = (NTSTATUS)0xC000017CL;
constexpr ULONG kRegNotifyChangeName = 0x1u;
constexpr ULONG kRegNotifyValidMask = 0x1000000Fu;
constexpr size_t kMaxWatches = 4096u;
constexpr auto kSyncWaitSlice = std::chrono::milliseconds(25);

struct SyncWaitState {
    bool Done = false;
    NTSTATUS Status = STATUS_SUCCESS;
};

struct RegNotifyWatch {
    uint64_t WatchId = 0;
    HANDLE KeyHandle = nullptr;
    std::wstring NormalizedNtPath;
    HANDLE Event = nullptr;
    uint64_t ApcRoutineUc = 0;
    uint64_t ApcContextUc = 0;
    uint64_t IosbGuestVa = 0;
    uint64_t TargetThreadUc = 0;
    ULONG CompletionFilter = 0;
    bool WatchTree = false;
    bool IsSync = false;
    std::shared_ptr<SyncWaitState> SyncState;
};

// Strictly leaf mutex: never held across WriteGuestIoStatusBlock,
// DeliverGuestIoCompletionNotification, ResetCallerIoEvent,
// VRegHandleManager, Allocate*, or FreePool.
std::mutex gNotifyMu;
std::condition_variable gNotifyCv;
uint64_t gNextWatchId = 1;
std::vector<RegNotifyWatch> gWatches;

std::wstring NormalizeNtKeyPath(const std::wstring& Raw) {
    std::wstring Out;
    Out.reserve(Raw.size());
    bool PrevSlash = false;
    for (wchar_t Ch : Raw) {
        wchar_t C = (Ch == L'/') ? L'\\' : (wchar_t)towlower(Ch);
        if (C == L'\\') {
            if (PrevSlash) continue;
            PrevSlash = true;
        } else {
            PrevSlash = false;
        }
        Out.push_back(C);
    }
    while (Out.size() > 1 && Out.back() == L'\\') {
        Out.pop_back();
    }
    return Out;
}

bool IsDescendantPath(const std::wstring& Mutated, const std::wstring& Watched) {
    if (Mutated.size() <= Watched.size() + 1) return false;
    if (Mutated.compare(0, Watched.size(), Watched) != 0) return false;
    return Mutated[Watched.size()] == L'\\';
}

bool IsDirectChildPath(const std::wstring& Mutated, const std::wstring& Watched) {
    if (!IsDescendantPath(Mutated, Watched)) return false;
    return Mutated.find(L'\\', Watched.size() + 1) == std::wstring::npos;
}

void CompleteAsyncWatches(const std::vector<RegNotifyWatch>& Triggered, NTSTATUS Status) {
    for (const auto& W : Triggered) {
        if (W.IsSync) continue;
        IoManager::WriteGuestIoStatusBlock(W.IosbGuestVa, Status, 0);
        IoManager::DeliverGuestIoCompletionNotification(
            W.Event,
            (PVOID)W.ApcRoutineUc,
            (PVOID)W.ApcContextUc,
            (PVOID)W.IosbGuestVa,
            W.TargetThreadUc);
    }
}

NTSTATUS h_ZwNotifyChangeKey(
    HANDLE KeyHandle,
    HANDLE Event,
    PVOID ApcRoutine,
    PVOID ApcContext,
    PVOID IoStatusBlock,
    ULONG CompletionFilter,
    BOOLEAN WatchTree,
    PVOID Buffer,
    ULONG BufferSize,
    BOOLEAN Asynchronous) {
    (void)Buffer;
    (void)BufferSize;

    // Resolve handle strictly outside gNotifyMu.
    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    std::wstring LocalRegPath = IsPureVReg
        ? VRegHandleManager::GetPath(KeyHandle)
        : VRegHandleManager::GetTrackedHostPath(KeyHandle);
    if (!KeyHandle || KeyHandle == INVALID_HANDLE_VALUE || LocalRegPath.empty()) {
        return kStatusInvalidHandle;
    }
    if (VirtualReg::IsKeyDeleted(LocalRegPath)) {
        return kStatusKeyDeleted;
    }

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint8_t IosbProbe[16] = {};
    if (!Uc || !IoStatusBlock || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)IoStatusBlock, IosbProbe, sizeof(IosbProbe))) {
        return kStatusInvalidParameter;
    }
    if ((CompletionFilter & 0xFu) == 0u || (CompletionFilter & ~kRegNotifyValidMask) != 0u) {
        return kStatusInvalidParameter;
    }

    std::wstring NtPath = VirtualReg::LocalRegPathToNtPath(LocalRegPath);
    std::wstring NormPath = NormalizeNtKeyPath(NtPath);
    if (NormPath.empty()) {
        return kStatusInvalidHandle;
    }

    // Reset caller event strictly outside gNotifyMu.
    IoManager::ResetCallerIoEvent(Event);

    const bool IsAsync = (Asynchronous != 0);
    auto SyncState = IsAsync ? nullptr : std::make_shared<SyncWaitState>();
    uint64_t WatchId = 0;
    const uint64_t TargetThreadUc = UnicornThread::GetCurrentEthreadUc();

    {
        std::lock_guard<std::mutex> Guard(gNotifyMu);
        if (gWatches.size() >= kMaxWatches) {
            return kStatusInsufficientResources;
        }
        WatchId = gNextWatchId++;
        RegNotifyWatch W;
        W.WatchId = WatchId;
        W.KeyHandle = KeyHandle;
        W.NormalizedNtPath = std::move(NormPath);
        W.Event = Event;
        W.ApcRoutineUc = (uint64_t)ApcRoutine;
        W.ApcContextUc = (uint64_t)ApcContext;
        W.IosbGuestVa = (uint64_t)IoStatusBlock;
        W.TargetThreadUc = TargetThreadUc;
        W.CompletionFilter = CompletionFilter;
        W.WatchTree = (WatchTree != 0);
        W.IsSync = !IsAsync;
        W.SyncState = SyncState;
        gWatches.push_back(std::move(W));
    }

    if (IsAsync) {
        return kStatusPending;
    }

    NTSTATUS FinalStatus = kStatusNotifyCleanup;
    auto CurThread = UnicornThread::GetCurrent();
    {
        std::unique_lock<std::mutex> Lock(gNotifyMu);
        while (!SyncState->Done) {
            if (KevlarGlobal::StopRequested ||
                (CurThread && CurThread->Terminated.load(std::memory_order_acquire))) {
                for (size_t I = 0; I < gWatches.size(); ++I) {
                    if (gWatches[I].WatchId == WatchId) {
                        gWatches.erase(gWatches.begin() + (ptrdiff_t)I);
                        break;
                    }
                }
                SyncState->Done = true;
                SyncState->Status = kStatusNotifyCleanup;
                break;
            }
            gNotifyCv.wait_for(Lock, kSyncWaitSlice);
        }
        FinalStatus = SyncState->Status;
    }

    // Complete strictly outside gNotifyMu.
    IoManager::WriteGuestIoStatusBlock((uint64_t)IoStatusBlock, FinalStatus, 0);
    IoManager::DeliverGuestIoCompletionNotification(
        Event, ApcRoutine, ApcContext, IoStatusBlock, TargetThreadUc);
    return FinalStatus;
}

} // namespace

namespace NtRegNotify {

void RegisterExports() {
    Provider::AddFuncImpl("ZwNotifyChangeKey", h_ZwNotifyChangeKey);
    Provider::AddFuncImpl("NtNotifyChangeKey", h_ZwNotifyChangeKey);
}

void NotifyPathMutated(const std::wstring& NtKeyPath, ULONG FilterBit) {
    if (NtKeyPath.empty() || FilterBit == 0u) return;
    std::wstring NormMutated = NormalizeNtKeyPath(NtKeyPath);
    if (NormMutated.empty()) return;

    std::vector<RegNotifyWatch> AsyncTriggered;
    bool AnySync = false;
    {
        std::lock_guard<std::mutex> Guard(gNotifyMu);
        size_t WriteIdx = 0;
        for (size_t I = 0; I < gWatches.size(); ++I) {
            auto& W = gWatches[I];
            bool FilterMatches = (W.CompletionFilter & FilterBit) != 0u;
            bool PathMatches = false;
            if (FilterMatches) {
                if (NormMutated == W.NormalizedNtPath) {
                    PathMatches = true;
                } else if (W.WatchTree && IsDescendantPath(NormMutated, W.NormalizedNtPath)) {
                    PathMatches = true;
                } else if ((FilterBit & kRegNotifyChangeName) != 0u &&
                           (W.CompletionFilter & kRegNotifyChangeName) != 0u &&
                           IsDirectChildPath(NormMutated, W.NormalizedNtPath)) {
                    PathMatches = true;
                }
            }
            if (PathMatches) {
                if (W.IsSync && W.SyncState) {
                    W.SyncState->Done = true;
                    W.SyncState->Status = STATUS_SUCCESS;
                    AnySync = true;
                } else {
                    AsyncTriggered.push_back(std::move(W));
                }
            } else {
                if (WriteIdx != I) gWatches[WriteIdx] = std::move(W);
                ++WriteIdx;
            }
        }
        gWatches.resize(WriteIdx);
    }

    if (AnySync) gNotifyCv.notify_all();
    CompleteAsyncWatches(AsyncTriggered, STATUS_SUCCESS);
}

void CancelWatchesForHandle(HANDLE KeyHandle) {
    if (!KeyHandle) return;
    std::vector<RegNotifyWatch> AsyncCanceled;
    bool AnySync = false;
    {
        std::lock_guard<std::mutex> Guard(gNotifyMu);
        size_t WriteIdx = 0;
        for (size_t I = 0; I < gWatches.size(); ++I) {
            auto& W = gWatches[I];
            if (W.KeyHandle == KeyHandle) {
                if (W.IsSync && W.SyncState) {
                    W.SyncState->Done = true;
                    W.SyncState->Status = kStatusNotifyCleanup;
                    AnySync = true;
                } else {
                    AsyncCanceled.push_back(std::move(W));
                }
            } else {
                if (WriteIdx != I) gWatches[WriteIdx] = std::move(W);
                ++WriteIdx;
            }
        }
        gWatches.resize(WriteIdx);
    }

    if (AnySync) gNotifyCv.notify_all();
    CompleteAsyncWatches(AsyncCanceled, kStatusNotifyCleanup);
}

void ResetAll() {
    bool AnySync = false;
    {
        std::lock_guard<std::mutex> Guard(gNotifyMu);
        for (auto& W : gWatches) {
            if (W.IsSync && W.SyncState) {
                W.SyncState->Done = true;
                W.SyncState->Status = kStatusNotifyCleanup;
                AnySync = true;
            }
        }
        gWatches.clear();
        gNextWatchId = 1;
    }
    if (AnySync) gNotifyCv.notify_all();
}

} // namespace NtRegNotify
