#include "core/io/irp_dispatch.h"
#include "core/io/io_manager.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "include/ntoskrnl_struct.h"
#include "host/config/config.h"
#include "api/mm/mm_mdl.h"
#include <Logger/Logger.h>

static IoManager::DispatchResult DispatchWriteSeh(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* WriteBuffer, ULONG WriteLength,
    LONGLONG WriteOffset, ULONG* BytesWritten, ULONG Key,
    const IoManager::AsyncGuestIoParams* AsyncParams)
{
    IoManager::DispatchResult Result = {};
    Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
    Result.Information = 0;
    Result.TimedOut = false;

    if (BytesWritten)
        *BytesWritten = 0;

    uint64_t TopDevUc = DeviceObjUcAddr;
    CCHAR StackSlots = 1;
    uint64_t DispatchAddr = 0;
    NTSTATUS FailSt = STATUS_SUCCESS;
    if (!ResolveTopStackDispatch(DeviceObjUcAddr, 0x04, TopDevUc, StackSlots, DispatchAddr, FailSt)) {
        Logger::Log("{YEL}IoManager::DispatchWrite: IRP_MJ_WRITE unavailable (0x%08x){RESET}\n", (uint32_t)FailSt);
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

    uint64_t SystemBufferUcAddr = 0;
    void* SystemBufferHost = nullptr;

    if (WriteLength > 0) {
        SystemBufferUcAddr = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, WriteLength, "IRP_WriteBuffer");
        if (!SystemBufferUcAddr) {
            IoManager::FreeIrp(IrpUcAddr);
            Result.Status = (NTSTATUS)0xC000009A;
            return Result;
        }

        SystemBufferHost = UnicornMem::UcToHost(SystemBufferUcAddr);
        if (SystemBufferHost && WriteBuffer)
            memcpy(SystemBufferHost, WriteBuffer, WriteLength);
    }

    PMDL WriteDirectMdl = nullptr;
    bool WriteDirectIo = false;
    if (auto* TopDevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(TopDevUc)) {
        WriteDirectIo = ((TopDevHost->Flags & 0x10) != 0);
    }
    if (WriteDirectIo) {
        IrpHost->AssociatedIrp.SystemBuffer = nullptr;
        IrpHost->UserBuffer = (void*)SystemBufferUcAddr;
        IrpHost->Flags = 0;
        if (SystemBufferUcAddr && WriteLength > 0) {
            WriteDirectMdl = h_IoAllocateMdl((PVOID)SystemBufferUcAddr, WriteLength, FALSE, FALSE, nullptr);
            if (!WriteDirectMdl) {
                UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
                IoManager::FreeIrp(IrpUcAddr);
                Result.Status = (NTSTATUS)0xC000009A;
                return Result;
            }
            h_MmBuildMdlForNonPagedPool(WriteDirectMdl);
            IrpHost->MdlAddress = WriteDirectMdl;
        }
    } else {
        IrpHost->AssociatedIrp.SystemBuffer = (void*)SystemBufferUcAddr;
        IrpHost->UserBuffer = (void*)SystemBufferUcAddr;
        IrpHost->Flags = 0x10 | 0x20;
    }

    IoSlHost->MajorFunction = 0x04;
    IoSlHost->MinorFunction = 0;
    IoSlHost->Flags = 0;
    IoSlHost->Control = 0;
    IoSlHost->Parameters.Write.Length = WriteLength;
    IoSlHost->Parameters.Write.Key = Key;
    IoSlHost->Parameters.Write.ByteOffset.QuadPart = WriteOffset;
    IoSlHost->DeviceObject = (_DEVICE_OBJECT*)TopDevUc;
    IoSlHost->FileObject = (_FILE_OBJECT*)FileObjUcAddr;

    IrpHost->RequestorMode = 1;
    IrpHost->CurrentLocation = StackSlots;
    IrpHost->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)IoSlUcAddr;

    HANDLE CompletionEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!CompletionEvent) {
        if (WriteDirectMdl && UnicornMem::IsTracked((uint64_t)WriteDirectMdl)) h_IoFreeMdl(WriteDirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    IoManager::DetachedAsyncIrpResources Candidate{};
    if (AsyncParams) {
        Candidate.IrpUcAddr = IrpUcAddr;
        Candidate.FileObjUcAddr = FileObjUcAddr;
        Candidate.MajorFunction = 0x04u;
        Candidate.IoMethod = 0u;
        Candidate.SystemBufferUcAddr = SystemBufferUcAddr;
        Candidate.DirectMdlUc = WriteDirectMdl;
        Candidate.Async = *AsyncParams;
    }

    CompletionMapInsert(IrpUcAddr, CompletionEvent, AsyncParams ? &Candidate : nullptr);

    Logger::Log("{CYN}IoManager::DispatchWrite -> 0x%llx TopDev=0x%llx Slots=%d IRP=0x%llx Len=%u{RESET}\n",
        DispatchAddr, TopDevUc, (int)StackSlots, IrpUcAddr, WriteLength);

    ThreadContext* DispatchThread = UnicornThread::CreateEx(
        DispatchAddr,
        TopDevUc,
        IrpUcAddr,
        0, 0,
        nullptr,
        true);

    if (!DispatchThread) {
        Logger::Log("{RED}IoManager::DispatchWrite: failed to create dispatch thread{RESET}\n");
        CompletionMapRemove(IrpUcAddr);
        CloseHandle(CompletionEvent);
        if (WriteDirectMdl && UnicornMem::IsTracked((uint64_t)WriteDirectMdl)) h_IoFreeMdl(WriteDirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }
    IrpHost->Tail.Overlay.Thread = (_ETHREAD*)DispatchThread->EthreadUcAddr;

    UnicornThread::Resume(DispatchThread);

    WaitForIrpDispatchCompletion(
        IrpUcAddr, CompletionEvent, DispatchThread, KevlarGlobal::IoctlWaitTimeoutMs, Result,
        AsyncParams ? &Candidate : nullptr);

    if (Result.PendingDetached) {
        Logger::Log("{CYN}IoManager::DispatchWrite detached pending IRP=0x%llx{RESET}\n", IrpUcAddr);
        return Result;
    }

    if (BytesWritten)
        *BytesWritten = (ULONG)Result.Information;

    CompletionMapRemove(IrpUcAddr);
    CloseHandle(CompletionEvent);
    if (WriteDirectMdl && UnicornMem::IsTracked((uint64_t)WriteDirectMdl)) h_IoFreeMdl(WriteDirectMdl);
    IrpHost->MdlAddress = nullptr;
    if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
    IoManager::FreeIrp(IrpUcAddr);

    Logger::Log("{CYN}IoManager::DispatchWrite result: Status=0x%08x Info=0x%llx%s{RESET}\n",
        Result.Status, (uint64_t)Result.Information,
        Result.TimedOut ? " (TIMEOUT)" : "");

    return Result;
}

IoManager::DispatchResult IoManager::DispatchWrite(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* WriteBuffer, ULONG WriteLength,
    LONGLONG WriteOffset, ULONG* BytesWritten, ULONG Key,
    const AsyncGuestIoParams* AsyncParams)
{
    __try {
        return DispatchWriteSeh(DeviceObjUcAddr, FileObjUcAddr,
            WriteBuffer, WriteLength, WriteOffset, BytesWritten, Key, AsyncParams);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IoManager::DispatchWrite: exception 0x%08x{RESET}\n", GetExceptionCode());
        DispatchResult Result = {};
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        if (BytesWritten)
            *BytesWritten = 0;
        return Result;
    }
}

static IoManager::DispatchResult DispatchReadSeh(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* ReadBuffer, ULONG ReadLength,
    LONGLONG ReadOffset, ULONG* BytesRead, ULONG Key,
    const IoManager::AsyncGuestIoParams* AsyncParams)
{
    IoManager::DispatchResult Result = {};
    Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
    Result.Information = 0;
    Result.TimedOut = false;

    if (BytesRead)
        *BytesRead = 0;

    uint64_t TopDevUc = DeviceObjUcAddr;
    CCHAR StackSlots = 1;
    uint64_t DispatchAddr = 0;
    NTSTATUS FailSt = STATUS_SUCCESS;
    if (!ResolveTopStackDispatch(DeviceObjUcAddr, 0x03, TopDevUc, StackSlots, DispatchAddr, FailSt)) {
        Logger::Log("{YEL}IoManager::DispatchRead: IRP_MJ_READ unavailable (0x%08x){RESET}\n", (uint32_t)FailSt);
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

    uint64_t OutputBufUcAddr = 0;
    void* OutputBufHost = nullptr;

    if (ReadLength > 0) {
        OutputBufUcAddr = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, ReadLength, "IRP_ReadBuffer");
        if (!OutputBufUcAddr) {
            IoManager::FreeIrp(IrpUcAddr);
            Result.Status = (NTSTATUS)0xC000009A;
            return Result;
        }
        OutputBufHost = UnicornMem::UcToHost(OutputBufUcAddr);
        if (OutputBufHost)
            memset(OutputBufHost, 0, ReadLength);
    }

    PMDL ReadDirectMdl = nullptr;
    bool ReadDirectIo = false;
    if (auto* TopDevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(TopDevUc)) {
        ReadDirectIo = ((TopDevHost->Flags & 0x10) != 0);
    }
    if (ReadDirectIo) {
        IrpHost->AssociatedIrp.SystemBuffer = nullptr;
        IrpHost->UserBuffer = (void*)OutputBufUcAddr;
        IrpHost->Flags = 0;
        if (OutputBufUcAddr && ReadLength > 0) {
            ReadDirectMdl = h_IoAllocateMdl((PVOID)OutputBufUcAddr, ReadLength, FALSE, FALSE, nullptr);
            if (!ReadDirectMdl) {
                UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                IoManager::FreeIrp(IrpUcAddr);
                Result.Status = (NTSTATUS)0xC000009A;
                return Result;
            }
            h_MmBuildMdlForNonPagedPool(ReadDirectMdl);
            IrpHost->MdlAddress = ReadDirectMdl;
        }
    } else {
        IrpHost->AssociatedIrp.SystemBuffer = (void*)OutputBufUcAddr;
        IrpHost->UserBuffer = (void*)OutputBufUcAddr;
        IrpHost->Flags = 0x10 | 0x40;
    }

    IoSlHost->MajorFunction = 0x03;
    IoSlHost->MinorFunction = 0;
    IoSlHost->Flags = 0;
    IoSlHost->Control = 0;
    IoSlHost->Parameters.Read.Length = ReadLength;
    IoSlHost->Parameters.Read.Key = Key;
    IoSlHost->Parameters.Read.ByteOffset.QuadPart = ReadOffset;
    IoSlHost->DeviceObject = (_DEVICE_OBJECT*)TopDevUc;
    IoSlHost->FileObject = (_FILE_OBJECT*)FileObjUcAddr;

    IrpHost->RequestorMode = 1;
    IrpHost->CurrentLocation = StackSlots;
    IrpHost->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)IoSlUcAddr;

    HANDLE CompletionEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!CompletionEvent) {
        if (ReadDirectMdl && UnicornMem::IsTracked((uint64_t)ReadDirectMdl)) h_IoFreeMdl(ReadDirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    IoManager::DetachedAsyncIrpResources Candidate{};
    if (AsyncParams) {
        Candidate.IrpUcAddr = IrpUcAddr;
        Candidate.FileObjUcAddr = FileObjUcAddr;
        Candidate.MajorFunction = 0x03u;
        Candidate.IoMethod = 0u;
        Candidate.SystemBufferUcAddr = OutputBufUcAddr;
        Candidate.OutputBufUcAddr = OutputBufUcAddr;
        Candidate.DirectMdlUc = ReadDirectMdl;
        Candidate.Async = *AsyncParams;
    }

    CompletionMapInsert(IrpUcAddr, CompletionEvent, AsyncParams ? &Candidate : nullptr);

    Logger::Log("{CYN}IoManager::DispatchRead -> 0x%llx TopDev=0x%llx Slots=%d IRP=0x%llx Len=%u{RESET}\n",
        DispatchAddr, TopDevUc, (int)StackSlots, IrpUcAddr, ReadLength);

    ThreadContext* DispatchThread = UnicornThread::CreateEx(
        DispatchAddr,
        TopDevUc,
        IrpUcAddr,
        0, 0,
        nullptr,
        true);

    if (!DispatchThread) {
        Logger::Log("{RED}IoManager::DispatchRead: failed to create dispatch thread{RESET}\n");
        CompletionMapRemove(IrpUcAddr);
        CloseHandle(CompletionEvent);
        if (ReadDirectMdl && UnicornMem::IsTracked((uint64_t)ReadDirectMdl)) h_IoFreeMdl(ReadDirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }
    IrpHost->Tail.Overlay.Thread = (_ETHREAD*)DispatchThread->EthreadUcAddr;

    UnicornThread::Resume(DispatchThread);

    WaitForIrpDispatchCompletion(
        IrpUcAddr, CompletionEvent, DispatchThread, KevlarGlobal::IoctlWaitTimeoutMs, Result,
        AsyncParams ? &Candidate : nullptr);

    if (Result.PendingDetached) {
        Logger::Log("{CYN}IoManager::DispatchRead detached pending IRP=0x%llx{RESET}\n", IrpUcAddr);
        return Result;
    }

    if (ReadBuffer && ReadLength > 0 && OutputBufHost) {
        ULONG CopyLen = (ReadLength < (ULONG)Result.Information) ? ReadLength : (ULONG)Result.Information;
        if (CopyLen > 0)
            memcpy(ReadBuffer, OutputBufHost, CopyLen);
    }

    if (BytesRead)
        *BytesRead = (ULONG)Result.Information;

    CompletionMapRemove(IrpUcAddr);
    CloseHandle(CompletionEvent);
    if (ReadDirectMdl && UnicornMem::IsTracked((uint64_t)ReadDirectMdl)) h_IoFreeMdl(ReadDirectMdl);
    IrpHost->MdlAddress = nullptr;
    if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
    IoManager::FreeIrp(IrpUcAddr);

    Logger::Log("{CYN}IoManager::DispatchRead result: Status=0x%08x Info=0x%llx%s{RESET}\n",
        Result.Status, (uint64_t)Result.Information,
        Result.TimedOut ? " (TIMEOUT)" : "");

    return Result;
}

IoManager::DispatchResult IoManager::DispatchRead(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    void* ReadBuffer, ULONG ReadLength,
    LONGLONG ReadOffset, ULONG* BytesRead, ULONG Key,
    const AsyncGuestIoParams* AsyncParams)
{
    __try {
        return DispatchReadSeh(DeviceObjUcAddr, FileObjUcAddr,
            ReadBuffer, ReadLength, ReadOffset, BytesRead, Key, AsyncParams);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IoManager::DispatchRead: exception 0x%08x{RESET}\n", GetExceptionCode());
        DispatchResult Result = {};
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        if (BytesRead)
            *BytesRead = 0;
        return Result;
    }
}
