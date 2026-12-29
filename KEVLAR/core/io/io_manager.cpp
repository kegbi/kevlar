#include "core/io/io_manager.h"
#include "core/io/irp_dispatch.h"
#include "api/io/io_device.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/debug/gdb_stub.h"
#include "include/ntoskrnl_struct.h"
#include "host/config/config.h"
#include <Logger/Logger.h>

std::unordered_map<uint64_t, IoManager::IrpCompletionInfo> CompletionMap;
std::mutex CompletionLock;
std::condition_variable CompletionCancelCv;

void IoManager::Initialize() {
    std::lock_guard<std::mutex> Guard(CompletionLock);
    CompletionMap.clear();
}

void IoManager::Shutdown() {
    std::lock_guard<std::mutex> Guard(CompletionLock);
    for (auto& Pair : CompletionMap) {
        if (Pair.second.Event) {
            SetEvent(Pair.second.Event);
            CloseHandle(Pair.second.Event);
            Pair.second.Event = nullptr;
        }
        if (Pair.second.DetachedAsync && Pair.second.Detached.IoMethod == 3u) {
            if (Pair.second.Detached.NeitherSharedHost) {
                _aligned_free(Pair.second.Detached.NeitherSharedHost);
            } else {
                if (Pair.second.Detached.NeitherInputHost) _aligned_free(Pair.second.Detached.NeitherInputHost);
                if (Pair.second.Detached.NeitherOutputHost) _aligned_free(Pair.second.Detached.NeitherOutputHost);
            }
        }
    }
    CompletionMap.clear();
}

void IoManager::SignalCompletion(uint64_t IrpUcAddr, NTSTATUS Status, ULONG_PTR Information) {
    DetachedAsyncIrpResources DetachedCopy{};
    bool HasDetached = false;
    bool FreeMemoryNow = true;
    {
        std::lock_guard<std::mutex> Guard(CompletionLock);
        auto It = CompletionMap.find(IrpUcAddr);
        if (It != CompletionMap.end() && !It->second.Completed) {
            It->second.Status = Status;
            It->second.Information = Information;
            It->second.Completed = true;
            if (It->second.DetachedAsync) {
                DetachedCopy = It->second.Detached;
                HasDetached = true;
                if (It->second.Event) {
                    CloseHandle(It->second.Event);
                    It->second.Event = nullptr;
                }
                if (It->second.ActiveCancelWaiters == 0) {
                    CompletionMap.erase(It);
                    FreeMemoryNow = true;
                } else {
                    It->second.DeferredAsyncFree = true;
                    FreeMemoryNow = false;
                }
            } else {
                if (It->second.Event) {
                    SetEvent(It->second.Event);
                }
            }
            Logger::Log("{CYN}IoManager::SignalCompletion IRP=0x%llx Status=0x%08x Info=0x%llx%s{RESET}\n",
                IrpUcAddr, Status, (uint64_t)Information, HasDetached ? " [async-detached]" : "");
        }
    }
    if (HasDetached) {
        FinalizeDetachedAsyncIrp(DetachedCopy, Status, Information, FreeMemoryNow);
    }
}

uint64_t IoManager::AllocateIrp(uc_engine* Uc, CCHAR StackSize) {
    uint64_t TotalSize = sizeof(_IRP) + (uint64_t)StackSize * sizeof(_IO_STACK_LOCATION);
    uint64_t IrpUcAddr = UnicornMem::AllocateVariable(Uc, TotalSize, "IRP");
    if (!IrpUcAddr) {
        Logger::Log("{RED}IoManager::AllocateIrp failed to allocate %llu bytes{RESET}\n", TotalSize);
        return 0;
    }

    auto IrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr);
    if (!IrpHost) {
        Logger::Log("{RED}IoManager::AllocateIrp UcToHost failed for 0x%llx{RESET}\n", IrpUcAddr);
        return 0;
    }

    memset(IrpHost, 0, (size_t)TotalSize);

    IrpHost->Type = 6;
    IrpHost->Size = (USHORT)TotalSize;
    IrpHost->StackCount = StackSize;
    IrpHost->CurrentLocation = StackSize + 1;

    uint64_t PastEndSlotUcAddr = IrpUcAddr + sizeof(_IRP) + (uint64_t)StackSize * sizeof(_IO_STACK_LOCATION);
    IrpHost->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)PastEndSlotUcAddr;
    IrpHost->Tail.Overlay.Thread = (_ETHREAD*)ETHREAD_BASE_UC;

    Logger::Log("{GRN}IoManager::AllocateIrp UC=0x%llx StackSize=%d TotalBytes=%llu{RESET}\n",
        IrpUcAddr, StackSize, TotalSize);

    return IrpUcAddr;
}

void IoManager::FreeIrp(uint64_t IrpUcAddr) {
    if (IrpUcAddr) {
        Logger::Log("{GRY}IoManager::FreeIrp 0x%llx{RESET}\n", IrpUcAddr);
        UnicornMem::FreePool(UnicornEmu::PrimaryEngine, IrpUcAddr);
    }
}

uint64_t IoManager::AllocateFileObject(uc_engine* Uc, uint64_t DeviceObjUcAddr) {
    uint64_t FileObjUcAddr = UnicornMem::AllocateVariable(Uc, sizeof(_FILE_OBJECT), "FileObject");
    if (!FileObjUcAddr) {
        Logger::Log("{RED}IoManager::AllocateFileObject allocation failed{RESET}\n");
        return 0;
    }

    auto FileObjHost = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr);
    if (!FileObjHost) {
        Logger::Log("{RED}IoManager::AllocateFileObject UcToHost failed{RESET}\n");
        return 0;
    }

    memset(FileObjHost, 0, sizeof(_FILE_OBJECT));
    FileObjHost->Type = 5;
    FileObjHost->Size = (SHORT)sizeof(_FILE_OBJECT);
    FileObjHost->DeviceObject = (_DEVICE_OBJECT*)DeviceObjUcAddr;
    FileObjHost->ReadAccess = 1;
    FileObjHost->WriteAccess = 1;

    Logger::Log("{GRN}IoManager::AllocateFileObject UC=0x%llx DevObj=0x%llx{RESET}\n",
        FileObjUcAddr, DeviceObjUcAddr);

    return FileObjUcAddr;
}

void IoManager::FreeFileObject(uint64_t FileObjUcAddr) {
    if (FileObjUcAddr) {
        Logger::Log("{GRY}IoManager::FreeFileObject 0x%llx{RESET}\n", FileObjUcAddr);
        UnicornMem::FreePool(UnicornEmu::PrimaryEngine, FileObjUcAddr);
    }
}

uint64_t ReadDispatchRoutine(_DRIVER_OBJECT* DrvObjHost, UCHAR MajorFunction) {
    if (MajorFunction >= 28)
        return 0;
    return (uint64_t)DrvObjHost->MajorFunction[MajorFunction];
}

bool ResolveTopStackDispatch(
    uint64_t BaseDeviceObjUcAddr,
    UCHAR MajorFunction,
    uint64_t& OutTopDevUc,
    CCHAR& OutStackSize,
    uint64_t& OutDispatchAddr,
    NTSTATUS& OutFailStatus)
{
    OutTopDevUc = (uint64_t)h_IoGetAttachedDevice((_DEVICE_OBJECT*)BaseDeviceObjUcAddr);
    if (!OutTopDevUc)
        OutTopDevUc = BaseDeviceObjUcAddr;

    auto* TopDevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(OutTopDevUc);
    OutStackSize = (TopDevHost && TopDevHost->StackSize > 1) ? TopDevHost->StackSize : 1;
    uint64_t DrvObjUc = (TopDevHost && TopDevHost->DriverObject) ? (uint64_t)TopDevHost->DriverObject : DRIVER_OBJ_BASE_UC;
    auto* DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvObjUc);
    if (!DrvObjHost) {
        OutDispatchAddr = 0;
        OutFailStatus = (NTSTATUS)0xC0000001L;
        return false;
    }

    OutDispatchAddr = ReadDispatchRoutine(DrvObjHost, MajorFunction);
    if (!OutDispatchAddr) {
        OutFailStatus = (NTSTATUS)0xC0000010L;
        return false;
    }
    OutFailStatus = STATUS_SUCCESS;
    return true;
}

void CompletionMapInsert(
    uint64_t IrpUcAddr,
    HANDLE Event,
    const IoManager::DetachedAsyncIrpResources* Candidate)
{
    std::lock_guard<std::mutex> Guard(CompletionLock);
    IoManager::IrpCompletionInfo Info{};
    Info.Event = Event;
    if (Candidate) {
        Info.HasCandidate = true;
        Info.Detached = *Candidate;
    }
    CompletionMap[IrpUcAddr] = Info;
}

void CompletionMapRemove(uint64_t IrpUcAddr) {
    std::unique_lock<std::mutex> Lock(CompletionLock);
    CompletionCancelCv.wait(Lock, [IrpUcAddr]() {
        auto It = CompletionMap.find(IrpUcAddr);
        return It == CompletionMap.end() || It->second.ActiveCancelWaiters == 0;
    });
    CompletionMap.erase(IrpUcAddr);
}

bool CompletionMapRead(uint64_t IrpUcAddr, NTSTATUS* OutStatus, ULONG_PTR* OutInfo) {
    std::lock_guard<std::mutex> Guard(CompletionLock);
    auto It = CompletionMap.find(IrpUcAddr);
    if (It != CompletionMap.end() && It->second.Completed) {
        *OutStatus = It->second.Status;
        *OutInfo = It->second.Information;
        return true;
    }
    return false;
}

void WaitForIrpDispatchCompletion(
    uint64_t IrpUcAddr,
    HANDLE CompletionEvent,
    ThreadContext* DispatchThread,
    DWORD TimeoutMs,
    IoManager::DispatchResult& Result,
    const IoManager::DetachedAsyncIrpResources* DetachCandidate)
{
    Result.PendingDetached = false;
    HANDLE WaitHandles[2] = { CompletionEvent, DispatchThread ? DispatchThread->HostThread : nullptr };
    DWORD HandleCount = (DispatchThread && DispatchThread->HostThread) ? 2 : 1;
    DWORD EffectiveTimeout = GdbStub::IsActive() ? INFINITE : TimeoutMs;
    DWORD WaitResult = WaitForMultipleObjects(HandleCount, WaitHandles, FALSE, EffectiveTimeout);

    NTSTATUS CompStatus = 0;
    ULONG_PTR CompInfo = 0;

    if (WaitResult == WAIT_OBJECT_0) {
        if (DispatchThread && DispatchThread->HostThread) {
            WaitForSingleObject(DispatchThread->HostThread, 250);
        }
        if (CompletionMapRead(IrpUcAddr, &CompStatus, &CompInfo)) {
            Result.Status = CompStatus;
            Result.Information = CompInfo;
        } else if (auto* FreshIrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr)) {
            Result.Status = FreshIrpHost->IoStatus.Status;
            Result.Information = FreshIrpHost->IoStatus.Information;
        }
        Result.TimedOut = false;
        UnicornThread::Terminate(DispatchThread, Result.Status);
        return;
    }

    if (HandleCount == 2 && WaitResult == WAIT_OBJECT_0 + 1) {
        if (CompletionMapRead(IrpUcAddr, &CompStatus, &CompInfo)) {
            Result.Status = CompStatus;
            Result.Information = CompInfo;
            Result.TimedOut = false;
            UnicornThread::Terminate(DispatchThread, Result.Status);
            return;
        }

        uint64_t ThreadRax = 0;
        if (DispatchThread && DispatchThread->Engine) {
            uc_reg_read(DispatchThread->Engine, UC_X86_REG_RAX, &ThreadRax);
        }
        const NTSTATUS DispatchRet = (NTSTATUS)(uint32_t)ThreadRax;
        auto* FreshIrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr);
        bool MarkedPending = (DispatchRet == (NTSTATUS)0x00000103L /*STATUS_PENDING*/);
        if (FreshIrpHost) {
            if (FreshIrpHost->PendingReturned != 0) {
                MarkedPending = true;
            }
            uint64_t CurSlotUc = (uint64_t)FreshIrpHost->Tail.Overlay.CurrentStackLocation;
            if (const auto* Sp = CurSlotUc ? (const _IO_STACK_LOCATION*)UnicornMem::UcToHost(CurSlotUc) : nullptr) {
                if ((Sp->Control & 0x01u /*SL_PENDING_RETURNED*/) != 0) {
                    MarkedPending = true;
                }
            }
        }
        UnicornThread::Terminate(DispatchThread, DispatchRet);

        if (!MarkedPending) {
            Result.Status = DispatchRet;
            if (FreshIrpHost) {
                Result.Information = FreshIrpHost->IoStatus.Information;
                if (Result.Status == 0 && FreshIrpHost->IoStatus.Status != 0) {
                    Result.Status = FreshIrpHost->IoStatus.Status;
                }
            }
            Result.TimedOut = false;
            return;
        }

        if (DetachCandidate && DetachCandidate->Async.AllowPendingReturn) {
            std::lock_guard<std::mutex> Guard(CompletionLock);
            auto It = CompletionMap.find(IrpUcAddr);
            if (It != CompletionMap.end() && It->second.Completed) {
                Result.Status = It->second.Status;
                Result.Information = It->second.Information;
                Result.TimedOut = false;
                return;
            }
            if (It != CompletionMap.end()) {
                It->second.DetachedAsync = true;
                It->second.Detached = *DetachCandidate;
                if (It->second.Event) {
                    CloseHandle(It->second.Event);
                    It->second.Event = nullptr;
                }
                if (FreshIrpHost && DetachCandidate->Async.OriginatingThreadUc) {
                    FreshIrpHost->Tail.Overlay.Thread = (_ETHREAD*)DetachCandidate->Async.OriginatingThreadUc;
                }
                Result.Status = (NTSTATUS)0x00000103L; // STATUS_PENDING
                Result.Information = 0;
                Result.TimedOut = false;
                Result.PendingDetached = true;
                return;
            }
        }

        // Synchronous handle / host replay caller: wait on CompletionEvent for worker/CSQ completion.
        DWORD SyncWait = WaitForSingleObject(CompletionEvent, EffectiveTimeout);
        if (SyncWait == WAIT_OBJECT_0) {
            if (CompletionMapRead(IrpUcAddr, &CompStatus, &CompInfo)) {
                Result.Status = CompStatus;
                Result.Information = CompInfo;
            } else if (auto* PostIrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr)) {
                Result.Status = PostIrpHost->IoStatus.Status;
                Result.Information = PostIrpHost->IoStatus.Information;
            }
            Result.TimedOut = false;
            return;
        }

        Logger::Log("{YEL}IoManager: pending IRP 0x%llx timed out after %u ms -> cancelling before teardown{RESET}\n",
            IrpUcAddr, TimeoutMs);
        h_IoCancelIrp((PVOID)IrpUcAddr);
        if (CompletionMapRead(IrpUcAddr, &CompStatus, &CompInfo)) {
            Result.Status = CompStatus;
            Result.Information = CompInfo;
            Result.TimedOut = false;
            return;
        }
        if (auto* PostIrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr)) {
            Result.Status = PostIrpHost->IoStatus.Status;
            Result.Information = PostIrpHost->IoStatus.Information;
        }
        Result.TimedOut = true;
        return;
    }

    // Timeout while dispatch routine itself was still executing
    Logger::Log("{YEL}IoManager: IRP 0x%llx timed out after %u ms{RESET}\n", IrpUcAddr, TimeoutMs);
    if (DispatchThread) {
        DispatchThread->ForceAbort.store(true, std::memory_order_release);
        DispatchThread->Terminated.store(true, std::memory_order_release);
        if (DispatchThread->Engine) uc_emu_stop(DispatchThread->Engine);
        if (DispatchThread->HostThreadId != 0) {
            UnicornEmu::StopTransientEnginesForOsTid(DispatchThread->HostThreadId);
        }
        if (DispatchThread->HostThread) WaitForSingleObject(DispatchThread->HostThread, 500);
    }
    h_IoCancelIrp((PVOID)IrpUcAddr);
    if (CompletionMapRead(IrpUcAddr, &CompStatus, &CompInfo)) {
        Result.Status = CompStatus;
        Result.Information = CompInfo;
        Result.TimedOut = false;
        UnicornThread::Terminate(DispatchThread, Result.Status);
        return;
    }
    if (auto* FreshIrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr)) {
        Result.Status = FreshIrpHost->IoStatus.Status;
        Result.Information = FreshIrpHost->IoStatus.Information;
    }
    Result.TimedOut = true;
    UnicornThread::Terminate(DispatchThread, Result.Status);
}

static IoManager::DispatchResult DispatchSimpleIrpSeh(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr, UCHAR MajorFunction) {
    IoManager::DispatchResult Result = {};
    Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
    Result.Information = 0;
    Result.TimedOut = false;

    uint64_t TopDevUc = DeviceObjUcAddr;
    CCHAR StackSlots = 1;
    uint64_t DispatchAddr = 0;
    NTSTATUS FailSt = STATUS_SUCCESS;
    if (!ResolveTopStackDispatch(DeviceObjUcAddr, MajorFunction, TopDevUc, StackSlots, DispatchAddr, FailSt)) {
        Logger::Log("{YEL}IoManager::DispatchSimple MJ=0x%02x: dispatch unavailable (0x%08x){RESET}\n",
            MajorFunction, (uint32_t)FailSt);
        Result.Status = FailSt;
        return Result;
    }

    uint64_t IrpUcAddr = IoManager::AllocateIrp(UnicornEmu::PrimaryEngine, StackSlots);
    if (!IrpUcAddr) {
        Result.Status = (NTSTATUS)0xC000009A;
        return Result;
    }

    auto IrpHost = (_IRP*)UnicornMem::UcToHost(IrpUcAddr);
    if (!IrpHost) {
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    uint64_t IoSlUcAddr = IrpUcAddr + sizeof(_IRP) + (uint64_t)(StackSlots - 1) * sizeof(_IO_STACK_LOCATION);
    auto IoSlHost = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(IoSlUcAddr);
    if (!IoSlHost) {
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    IoSlHost->MajorFunction = MajorFunction;
    IoSlHost->MinorFunction = 0;
    IoSlHost->Flags = 0;
    IoSlHost->Control = 0;
    IoSlHost->DeviceObject = (_DEVICE_OBJECT*)TopDevUc;
    IoSlHost->FileObject = (_FILE_OBJECT*)FileObjUcAddr;

    IrpHost->RequestorMode = (MajorFunction == 0x10 /*IRP_MJ_SHUTDOWN*/) ? 0 : 1;
    IrpHost->CurrentLocation = StackSlots;
    IrpHost->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)IoSlUcAddr;

    HANDLE CompletionEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!CompletionEvent) {
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    CompletionMapInsert(IrpUcAddr, CompletionEvent);

    Logger::Log("{CYN}IoManager::Dispatch MJ=0x%02x -> 0x%llx TopDev=0x%llx (Base=0x%llx Slots=%d) IRP=0x%llx{RESET}\n",
        MajorFunction, DispatchAddr, TopDevUc, DeviceObjUcAddr, (int)StackSlots, IrpUcAddr);

    ThreadContext* DispatchThread = UnicornThread::CreateEx(
        DispatchAddr,
        TopDevUc,
        IrpUcAddr,
        0, 0,
        nullptr,
        true);

    if (!DispatchThread) {
        Logger::Log("{RED}IoManager::Dispatch MJ=0x%02x: failed to create dispatch thread{RESET}\n", MajorFunction);
        CompletionMapRemove(IrpUcAddr);
        CloseHandle(CompletionEvent);
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }
    IrpHost->Tail.Overlay.Thread = (_ETHREAD*)DispatchThread->EthreadUcAddr;
    UnicornThread::Resume(DispatchThread);

    WaitForIrpDispatchCompletion(IrpUcAddr, CompletionEvent, DispatchThread, KevlarGlobal::IoctlWaitTimeoutMs, Result);

    CompletionMapRemove(IrpUcAddr);
    CloseHandle(CompletionEvent);
    IoManager::FreeIrp(IrpUcAddr);

    Logger::Log("{CYN}IoManager::Dispatch MJ=0x%02x result: Status=0x%08x Info=0x%llx%s{RESET}\n",
        MajorFunction, Result.Status, (uint64_t)Result.Information,
        Result.TimedOut ? " (TIMEOUT)" : "");

    return Result;
}

static IoManager::DispatchResult DispatchSimpleIrp(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr, UCHAR MajorFunction) {
    __try {
        return DispatchSimpleIrpSeh(DeviceObjUcAddr, FileObjUcAddr, MajorFunction);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IoManager::DispatchSimple MJ=0x%02x: exception 0x%08x{RESET}\n",
            MajorFunction, GetExceptionCode());
        IoManager::DispatchResult Result = {};
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }
}

IoManager::DispatchResult IoManager::DispatchCreate(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr) {
    return DispatchSimpleIrp(DeviceObjUcAddr, FileObjUcAddr, 0x00);
}

IoManager::DispatchResult IoManager::DispatchClose(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr) {
    return DispatchSimpleIrp(DeviceObjUcAddr, FileObjUcAddr, 0x02);
}

IoManager::DispatchResult IoManager::DispatchCleanup(uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr) {
    return DispatchSimpleIrp(DeviceObjUcAddr, FileObjUcAddr, 0x12);
}

IoManager::DispatchResult IoManager::DispatchShutdown(uint64_t DeviceObjUcAddr) {
    return DispatchSimpleIrp(DeviceObjUcAddr, 0, 0x10);
}
