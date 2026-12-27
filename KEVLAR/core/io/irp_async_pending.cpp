#include "include/common.h"
#include "core/io/irp_dispatch.h"
#include "core/io/io_manager.h"
#include "core/object/handle_manager.h"
#include "core/process/unicorn_threading.h"
#include "api/io/io_device.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_event.h"
#include "api/mm/mm_mdl.h"
#include "api/nt/nt_file.h"
#include <algorithm>
#include <malloc.h>
#include <vector>

namespace {

uint64_t NTAPI IopFreeCompletionApcSentinel(uint64_t ApcUc, uint64_t, uint64_t, uint64_t, uint64_t) {
    if (ApcUc && UnicornMem::IsTracked(ApcUc)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, ApcUc);
    }
    return 0;
}

uint64_t gIoCompletionApcKernelSentinel = 0;

uint64_t GetIoCompletionApcKernelSentinel() {
    if (!gIoCompletionApcKernelSentinel) {
        gIoCompletionApcKernelSentinel = UnicornEmu::AllocateSentinel("IopCompletionApcKernelRoutine", (PVOID)IopFreeCompletionApcSentinel);
    }
    return gIoCompletionApcKernelSentinel;
}

void WriteGuestBytesSafe(uint64_t GuestVa, const void* Src, size_t Len) {
    if (!GuestVa || !Src || Len == 0)
        return;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const auto* Bytes = static_cast<const uint8_t*>(Src);
    size_t Done = 0;
    while (Done < Len) {
        const uint64_t CurVa = GuestVa + Done;
        const size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        const size_t Chunk = (std::min)(Len - Done, PageRem);
        if (void* HostChunk = UnicornMem::ResolveGuestToHost(CurVa)) {
            memcpy(HostChunk, Bytes + Done, Chunk);
        } else if (Uc) {
            uc_mem_write(Uc, CurVa, Bytes + Done, Chunk);
        }
        Done += Chunk;
    }
}

void FreeDetachedIrpMemory(const IoManager::DetachedAsyncIrpResources& Detached) {
    if (Detached.IrpUcAddr) {
        if (auto* HostIrp = (_IRP*)UnicornMem::UcToHost(Detached.IrpUcAddr)) {
            if (Detached.DirectMdlUc && HostIrp->MdlAddress == Detached.DirectMdlUc) {
                HostIrp->MdlAddress = nullptr;
            }
        }
    }
    if (Detached.DirectMdlUc && UnicornMem::IsTracked((uint64_t)Detached.DirectMdlUc)) {
        h_IoFreeMdl((PMDL)Detached.DirectMdlUc);
    }
    if (Detached.IoMethod == 3u) {
        if (Detached.NeitherSharedHost) {
            if (Detached.OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, Detached.OutputBufUcAddr);
            _aligned_free(Detached.NeitherSharedHost);
        } else {
            if (Detached.NeitherInputHost) {
                if (Detached.InputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, Detached.InputBufUcAddr);
                _aligned_free(Detached.NeitherInputHost);
            }
            if (Detached.NeitherOutputHost) {
                if (Detached.OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, Detached.OutputBufUcAddr);
                _aligned_free(Detached.NeitherOutputHost);
            }
        }
    } else {
        if (Detached.SystemBufferUcAddr) {
            UnicornMem::FreePool(UnicornEmu::PrimaryEngine, Detached.SystemBufferUcAddr);
        }
        if (Detached.OutputBufUcAddr && Detached.OutputBufUcAddr != Detached.SystemBufferUcAddr) {
            UnicornMem::FreePool(UnicornEmu::PrimaryEngine, Detached.OutputBufUcAddr);
        }
    }
    if (Detached.IrpUcAddr) {
        IoManager::FreeIrp(Detached.IrpUcAddr);
    }
}

} // namespace

void IoManager::ResetAsyncPendingState() {
    gIoCompletionApcKernelSentinel = 0;
}

void IoManager::ResetCallerIoEvent(HANDLE Event) {
    if (!Event)
        return;
    if (uint64_t EvObjUc = HandleManager::GetKernelObject((uintptr_t)Event)) {
        h_KeClearEvent((_KEVENT*)EvObjUc);
        return;
    }
    if (uintptr_t MappedEv = HandleManager::GetHandle((uintptr_t)Event)) {
        ResetEvent((HANDLE)MappedEv);
    }
}

void IoManager::WriteGuestIoStatusBlock(uint64_t IosbGuestVa, NTSTATUS Status, ULONG_PTR Info) {
    if (!IosbGuestVa)
        return;
    _IO_STATUS_BLOCK LocalIsb{};
    LocalIsb.Status = Status;
    LocalIsb.Information = Info;
    WriteGuestBytesSafe(IosbGuestVa, &LocalIsb, sizeof(LocalIsb));
}

void IoManager::DeliverGuestIoCompletionNotification(
    HANDLE Event,
    PVOID ApcRoutine,
    PVOID ApcContext,
    PVOID IoStatusBlock,
    uint64_t TargetThreadUc)
{
    // Queue the I/O completion Kernel APC onto TargetThreadUc BEFORE signaling Event so any caller
    // waiting in KeWaitForSingleObject(Event) wakes with the APC already queued for wait-exit delivery.
    if (ApcRoutine) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        const uint64_t KernelSentinel = GetIoCompletionApcKernelSentinel();
        uint64_t ApcUc = Uc ? UnicornMem::AllocatePoolWithTag(Uc, sizeof(_KAPC), 'cApI') : 0ULL;
        if (ApcUc && KernelSentinel) {
            uint64_t EffThreadUc = TargetThreadUc ? TargetThreadUc : UnicornThread::GetCurrentEthreadUc();
            h_KeInitializeApc(
                (_KAPC*)ApcUc,
                (_KTHREAD*)EffThreadUc,
                0 /* OriginalApcEnvironment */,
                (void*)KernelSentinel,
                (void*)KernelSentinel,
                ApcRoutine,
                0 /* KernelMode Normal APC -> PIO_APC_ROUTINE(ApcContext, IoStatusBlock, 0) */,
                ApcContext);
            if (!h_KeInsertQueueApc((_KAPC*)ApcUc, IoStatusBlock, nullptr, 0)) {
                UnicornMem::FreePool(Uc, ApcUc);
            }
        }
    }
    if (Event) {
        if (uint64_t EvObjUc = HandleManager::GetKernelObject((uintptr_t)Event)) {
            h_KeSetEvent((_KEVENT*)EvObjUc, 0, FALSE);
        } else if (uintptr_t MappedEv = HandleManager::GetHandle((uintptr_t)Event)) {
            SetEvent((HANDLE)MappedEv);
        } else if ((uintptr_t)Event < 0xFFFF000000000000ULL) {
            SetEvent(Event);
        }
    }
}

void IoManager::FreeDetachedAsyncIrpResources(const DetachedAsyncIrpResources& Detached) {
    FreeDetachedIrpMemory(Detached);
}

void IoManager::FinalizeDetachedAsyncIrp(
    const DetachedAsyncIrpResources& Detached,
    NTSTATUS Status,
    ULONG_PTR Information,
    bool FreeMemory)
{
    const bool IsNtError = ((((uint32_t)Status) >> 30) == 3u);
    if (!IsNtError && Detached.Async.CallerOutputGuestVa != 0 && Detached.Async.CallerOutputLength > 0 && Information > 0) {
        uint64_t SrcUc = 0;
        if (Detached.MajorFunction == 0x03u /*IRP_MJ_READ*/) {
            SrcUc = Detached.OutputBufUcAddr ? Detached.OutputBufUcAddr : Detached.SystemBufferUcAddr;
        } else if (Detached.MajorFunction == 0x0Eu || Detached.MajorFunction == 0x0Du) {
            SrcUc = (Detached.IoMethod == 0u) ? Detached.SystemBufferUcAddr : Detached.OutputBufUcAddr;
        }
        const void* SrcHost = SrcUc ? UnicornMem::UcToHost(SrcUc) : nullptr;
        const size_t CopyLen = (std::min<size_t>)((size_t)Detached.Async.CallerOutputLength, (size_t)Information);
        if (SrcHost && CopyLen > 0) {
            WriteGuestBytesSafe(Detached.Async.CallerOutputGuestVa, SrcHost, CopyLen);
        }
    }

    if (!IsNtError && Detached.Async.UpdateFileOffsetOnComplete &&
        Detached.FileObjUcAddr != 0 && Detached.Async.BaseByteOffset >= 0) {
        if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost(Detached.FileObjUcAddr)) {
            HostFo->CurrentByteOffset.QuadPart = Detached.Async.BaseByteOffset + (LONGLONG)Information;
        }
    }

    WriteGuestIoStatusBlock(Detached.Async.CallerIosbGuestVa, Status, Information);
    DeliverGuestIoCompletionNotification(
        Detached.Async.CallerEvent,
        (PVOID)Detached.Async.ApcRoutineUc,
        (PVOID)Detached.Async.ApcContextUc,
        (PVOID)Detached.Async.CallerIosbGuestVa,
        Detached.Async.OriginatingThreadUc);

    Logger::Log("{GRN}IoManager::FinalizeDetachedAsyncIrp IRP=0x%llx MJ=0x%02x Status=0x%08x Info=0x%llx{RESET}\n",
        Detached.IrpUcAddr, (unsigned)Detached.MajorFunction, (uint32_t)Status, (uint64_t)Information);

    if (FreeMemory) {
        FreeDetachedIrpMemory(Detached);
    }
}

uint32_t IoManager::CancelPendingAsyncIrpsForFileObject(
    uint64_t FileObjUcAddr,
    uint64_t FilterOriginThreadUc,
    uint64_t FilterIosbGuestVa,
    bool* OutMatchedAny)
{
    if (OutMatchedAny)
        *OutMatchedAny = false;
    if (!FileObjUcAddr)
        return 0;

    std::vector<uint64_t> ToCancel;
    {
        std::lock_guard<std::mutex> Guard(CompletionLock);
        for (auto& [IrpUc, Info] : CompletionMap) {
            if (Info.Completed)
                continue;
            if ((!Info.DetachedAsync && !Info.HasCandidate) || Info.Detached.FileObjUcAddr != FileObjUcAddr)
                continue;
            if (FilterOriginThreadUc != 0 && Info.Detached.Async.OriginatingThreadUc != FilterOriginThreadUc)
                continue;
            if (FilterIosbGuestVa != 0 && Info.Detached.Async.CallerIosbGuestVa != FilterIosbGuestVa)
                continue;
            Info.ActiveCancelWaiters++;
            ToCancel.push_back(IrpUc);
        }
    }

    if (!ToCancel.empty() && OutMatchedAny) {
        *OutMatchedAny = true;
    }

    uint32_t CancelledCount = 0;
    for (uint64_t IrpUc : ToCancel) {
        if (h_IoCancelIrp((PVOID)IrpUc)) {
            CancelledCount++;
        }

        DetachedAsyncIrpResources DeferredFree{};
        bool ShouldFreeDeferred = false;
        {
            std::lock_guard<std::mutex> Guard(CompletionLock);
            auto It = CompletionMap.find(IrpUc);
            if (It != CompletionMap.end()) {
                if (It->second.ActiveCancelWaiters > 0) {
                    It->second.ActiveCancelWaiters--;
                }
                if (It->second.ActiveCancelWaiters == 0 && It->second.DeferredAsyncFree) {
                    DeferredFree = It->second.Detached;
                    ShouldFreeDeferred = true;
                    CompletionMap.erase(It);
                }
            }
        }
        CompletionCancelCv.notify_all();
        if (ShouldFreeDeferred) {
            FreeDetachedIrpMemory(DeferredFree);
        }
    }
    return CancelledCount;
}

NTSTATUS h_ZwCancelIoFile(HANDLE FileHandle, PVOID IoStatusBlock) {
    if (!IoStatusBlock || !UnicornMem::ResolveGuestToHost((uint64_t)IoStatusBlock))
        return (NTSTATUS)0xC0000005L;
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE)
        return (NTSTATUS)0xC0000008L;

    uint64_t DevUc = 0, FileObjUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FileObjUc)) {
        const uint64_t CallerThreadUc = UnicornThread::GetCurrentEthreadUc();
        uint32_t Cancelled = IoManager::CancelPendingAsyncIrpsForFileObject(FileObjUc, CallerThreadUc, 0, nullptr);
        IoManager::WriteGuestIoStatusBlock((uint64_t)IoStatusBlock, STATUS_SUCCESS, 0);
        Logger::Log("{CYN}\tZwCancelIoFile(handle=%p fileObj=0x%llx) -> cancelled=%u{RESET}\n",
            FileHandle, FileObjUc, Cancelled);
        return STATUS_SUCCESS;
    }

    IoManager::WriteGuestIoStatusBlock((uint64_t)IoStatusBlock, STATUS_SUCCESS, 0);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwCancelIoFileEx(HANDLE FileHandle, PVOID IoRequestToCancel, PVOID IoStatusBlock) {
    if (!IoStatusBlock || !UnicornMem::ResolveGuestToHost((uint64_t)IoStatusBlock))
        return (NTSTATUS)0xC0000005L;
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE)
        return (NTSTATUS)0xC0000008L;

    uint64_t DevUc = 0, FileObjUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FileObjUc)) {
        bool Matched = false;
        uint32_t Cancelled = IoManager::CancelPendingAsyncIrpsForFileObject(
            FileObjUc, 0 /* any thread */, (uint64_t)IoRequestToCancel, &Matched);
        const NTSTATUS St = Matched ? STATUS_SUCCESS : (NTSTATUS)0xC0000225L /*STATUS_NOT_FOUND*/;
        IoManager::WriteGuestIoStatusBlock((uint64_t)IoStatusBlock, St, 0);
        static std::atomic<uint64_t> sCancelMissLogCount{ 0 };
        if (Matched || sCancelMissLogCount.fetch_add(1, std::memory_order_relaxed) < 16 ||
            UnicornEmu::DiagnosticHooksEnabled) {
            Logger::Log("{CYN}\tZwCancelIoFileEx(handle=%p fileObj=0x%llx targetIosb=%p) -> st=0x%08x cancelled=%u{RESET}\n",
                FileHandle, FileObjUc, IoRequestToCancel, (uint32_t)St, Cancelled);
        }
        return St;
    }

    const NTSTATUS FallbackSt = IoRequestToCancel ? (NTSTATUS)0xC0000225L : STATUS_SUCCESS;
    IoManager::WriteGuestIoStatusBlock((uint64_t)IoStatusBlock, FallbackSt, 0);
    return FallbackSt;
}
