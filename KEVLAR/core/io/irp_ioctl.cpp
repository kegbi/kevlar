#include "core/io/irp_dispatch.h"
#include "core/io/io_manager.h"
#include "core/io/ioctl_framing_xxtea.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "include/ntoskrnl_struct.h"
#include "core/loader/os_layout.h"
#include "host/config/config.h"
#include "api/mm/mm_mdl.h"
#include "api/ps/ps_process.h"
#include <Logger/Logger.h>
#include <malloc.h>

static uint32_t ResolveReplayCallerPid() {
    auto Ethread = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC);
    if (Ethread) {
        uint32_t Pid = (uint32_t)(uintptr_t)OsLayout::GetThreadCidProcess(Ethread);
        if (Pid != 0) return Pid;
    }
    return 4u;
}

static IoManager::DispatchResult DispatchDeviceIoControlSeh(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    ULONG IoControlCode,
    void* InputBuffer, ULONG InputLength,
    void* OutputBuffer, ULONG OutputLength,
    ULONG* BytesReturned,
    bool InPlaceNeither,
    uint64_t* OutBufferUcAddr,
    ULONG XxteaBytes,
    ULONG XxteaRounds,
    const KevlarIoctlFraming::XxteaSeedConfig* XxteaSeed,
    const IoManager::AsyncGuestIoParams* AsyncParams)
{
    if (OutBufferUcAddr)
        *OutBufferUcAddr = 0;
    IoManager::DispatchResult Result = {};
    Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
    Result.Information = 0;
    Result.TimedOut = false;

    if (BytesReturned)
        *BytesReturned = 0;

    const UCHAR MajorFn = (AsyncParams && AsyncParams->MajorFunction != 0) ? AsyncParams->MajorFunction : 0x0Eu;
    uint64_t TopDevUc = DeviceObjUcAddr;
    CCHAR StackSlots = 1;
    uint64_t DispatchAddr = 0;
    NTSTATUS FailSt = STATUS_SUCCESS;
    if (!ResolveTopStackDispatch(DeviceObjUcAddr, MajorFn, TopDevUc, StackSlots, DispatchAddr, FailSt)) {
        Logger::Log("{YEL}IoManager::DispatchIoctl: MajorFunction=0x%02x unavailable (0x%08x){RESET}\n", (unsigned)MajorFn, (uint32_t)FailSt);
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

    ULONG Method = IoControlCode & 3;
    uint64_t SystemBufferUcAddr = 0;
    uint64_t OutputBufUcAddr = 0;
    uint64_t InputBufUcAddr = 0;
    PMDL DirectMdl = nullptr;
    void* SystemBufferHost = nullptr;
    void* NeitherUserSharedHost = nullptr;
    void* NeitherUserInputHost = nullptr;
    void* NeitherUserOutputHost = nullptr;
    uint32_t FrameKey[4] = {};
    bool DidXxteaEncrypt = false;
    const KevlarIoctlFraming::XxteaSeedConfig DefaultSeed{};
    const KevlarIoctlFraming::XxteaSeedConfig& SeedCfg = XxteaSeed ? *XxteaSeed : DefaultSeed;
    uint32_t ActiveXxteaBytes = 0;
    uint32_t ActiveXxteaRounds = 0;
    if (XxteaSeed != nullptr && XxteaBytes >= 8 && (XxteaBytes % 4u) == 0u && XxteaRounds > 0u) {
        ActiveXxteaBytes = XxteaBytes;
        ActiveXxteaRounds = XxteaRounds;
    }

    switch (Method) {
    case 0: {
        ULONG BufSize = (InputLength > OutputLength) ? InputLength : OutputLength;
        if (BufSize == 0) BufSize = 1;

        SystemBufferUcAddr = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, BufSize, "IRP_SystemBuffer");
        if (!SystemBufferUcAddr) {
            IoManager::FreeIrp(IrpUcAddr);
            Result.Status = (NTSTATUS)0xC000009A;
            return Result;
        }

        SystemBufferHost = UnicornMem::UcToHost(SystemBufferUcAddr);
        if (SystemBufferHost && InputBuffer && InputLength > 0)
            memcpy(SystemBufferHost, InputBuffer, InputLength);

        IrpHost->AssociatedIrp.SystemBuffer = (void*)SystemBufferUcAddr;
        IrpHost->UserBuffer = (void*)SystemBufferUcAddr;

        IrpHost->Flags = 0x10 | 0x20;
        if (OutputLength > 0)
            IrpHost->Flags |= 0x40;
        break;
    }
    case 1:
    case 2: {
        if (InputLength > 0) {
            SystemBufferUcAddr = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, InputLength, "IRP_DirectInput");
            if (SystemBufferUcAddr) {
                SystemBufferHost = UnicornMem::UcToHost(SystemBufferUcAddr);
                if (SystemBufferHost && InputBuffer)
                    memcpy(SystemBufferHost, InputBuffer, InputLength);
            }
        }

        if (OutputLength > 0) {
            OutputBufUcAddr = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, OutputLength, "IRP_DirectOutput");
            if (!OutputBufUcAddr) {
                if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
                IoManager::FreeIrp(IrpUcAddr);
                Result.Status = (NTSTATUS)0xC000009A;
                return Result;
            }
            if (Method == 1 && OutputBuffer) {
                if (auto* DirectBufHost = UnicornMem::UcToHost(OutputBufUcAddr)) {
                    memcpy(DirectBufHost, OutputBuffer, OutputLength);
                }
            }
            DirectMdl = h_IoAllocateMdl((PVOID)OutputBufUcAddr, OutputLength, FALSE, FALSE, nullptr);
            if (!DirectMdl) {
                UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
                IoManager::FreeIrp(IrpUcAddr);
                Result.Status = (NTSTATUS)0xC000009A;
                return Result;
            }
            h_MmBuildMdlForNonPagedPool(DirectMdl);
        }

        IrpHost->AssociatedIrp.SystemBuffer = (void*)SystemBufferUcAddr;
        IrpHost->MdlAddress = DirectMdl;
        IrpHost->UserBuffer = (void*)OutputBufUcAddr;
        break;
    }
    case 3: {
        if (InPlaceNeither) {
            ULONG SharedLen = (InputLength > OutputLength) ? InputLength : OutputLength;
            if (SharedLen == 0) SharedLen = 1;
            size_t AllocBytes = (size_t)(((uint64_t)SharedLen + 0xFFFULL) & ~0xFFFULL);
            NeitherUserSharedHost = _aligned_malloc(AllocBytes, 0x1000);
            uint64_t SharedUcAddr = 0;
            if (NeitherUserSharedHost) {
                memset(NeitherUserSharedHost, 0, AllocBytes);
                SharedUcAddr = UnicornMem::AllocateUsermode(UnicornEmu::PrimaryEngine, AllocBytes, NeitherUserSharedHost);
            }
            if (SharedUcAddr && NeitherUserSharedHost) {
                if (InputBuffer && InputLength > 0)
                    memcpy(NeitherUserSharedHost, InputBuffer, InputLength);
                if (ActiveXxteaBytes >= 8 && SharedLen >= ActiveXxteaBytes) {
                    KevlarIoctlFraming::DeriveXxteaKey(SharedUcAddr, ResolveReplayCallerPid(), FrameKey, SeedCfg);
                    KevlarIoctlFraming::XxteaEncryptWords(NeitherUserSharedHost, ActiveXxteaBytes / 4u, ActiveXxteaRounds, FrameKey);
                    DidXxteaEncrypt = true;
                }
            }
            InputBufUcAddr = SharedUcAddr;
            OutputBufUcAddr = SharedUcAddr;
            if (OutBufferUcAddr)
                *OutBufferUcAddr = SharedUcAddr;
        } else {
            if (InputLength > 0) {
                size_t InAlloc = (size_t)(((uint64_t)InputLength + 0xFFFULL) & ~0xFFFULL);
                NeitherUserInputHost = _aligned_malloc(InAlloc, 0x1000);
                if (NeitherUserInputHost) {
                    memset(NeitherUserInputHost, 0, InAlloc);
                    if (InputBuffer) memcpy(NeitherUserInputHost, InputBuffer, InputLength);
                    InputBufUcAddr = UnicornMem::AllocateUsermode(UnicornEmu::PrimaryEngine, InAlloc, NeitherUserInputHost);
                }
            }

            if (OutputLength > 0) {
                size_t OutAlloc = (size_t)(((uint64_t)OutputLength + 0xFFFULL) & ~0xFFFULL);
                NeitherUserOutputHost = _aligned_malloc(OutAlloc, 0x1000);
                if (NeitherUserOutputHost) {
                    memset(NeitherUserOutputHost, 0, OutAlloc);
                    OutputBufUcAddr = UnicornMem::AllocateUsermode(UnicornEmu::PrimaryEngine, OutAlloc, NeitherUserOutputHost);
                }
            }
            if (OutBufferUcAddr)
                *OutBufferUcAddr = OutputBufUcAddr ? OutputBufUcAddr : InputBufUcAddr;
        }

        IoSlHost->Parameters.DeviceIoControl.Type3InputBuffer = (void*)InputBufUcAddr;
        IrpHost->UserBuffer = (void*)OutputBufUcAddr;
        break;
    }
    }

    UCHAR SlAccessFlags = 0x03u;
    if (FileObjUcAddr) {
        if (const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr)) {
            SlAccessFlags = (UCHAR)((HostFo->ReadAccess ? 0x01u : 0u) | (HostFo->WriteAccess ? 0x02u : 0u));
        }
    }

    IoSlHost->MajorFunction = MajorFn;
    IoSlHost->MinorFunction = 0;
    IoSlHost->Flags = SlAccessFlags;
    IoSlHost->Control = 0;
    IoSlHost->Parameters.DeviceIoControl.IoControlCode = IoControlCode;
    IoSlHost->Parameters.DeviceIoControl.InputBufferLength = InputLength;
    IoSlHost->Parameters.DeviceIoControl.OutputBufferLength = OutputLength;
    IoSlHost->DeviceObject = (_DEVICE_OBJECT*)TopDevUc;
    IoSlHost->FileObject = (_FILE_OBJECT*)FileObjUcAddr;

    IrpHost->RequestorMode = 1;
    IrpHost->CurrentLocation = StackSlots;
    IrpHost->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)IoSlUcAddr;

    HANDLE CompletionEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!CompletionEvent) {
        if (DirectMdl && UnicornMem::IsTracked((uint64_t)DirectMdl)) h_IoFreeMdl(DirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (Method == 0) {
            if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
        } else if (Method == 1 || Method == 2) {
            if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
            if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
        } else if (Method == 3) {
            if (NeitherUserSharedHost) {
                if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                _aligned_free(NeitherUserSharedHost);
            } else {
                if (NeitherUserInputHost) {
                    if (InputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, InputBufUcAddr);
                    _aligned_free(NeitherUserInputHost);
                }
                if (NeitherUserOutputHost) {
                    if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                    _aligned_free(NeitherUserOutputHost);
                }
            }
        }
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }

    IoManager::DetachedAsyncIrpResources Candidate{};
    if (AsyncParams) {
        Candidate.IrpUcAddr = IrpUcAddr;
        Candidate.FileObjUcAddr = FileObjUcAddr;
        Candidate.MajorFunction = MajorFn;
        Candidate.IoMethod = Method;
        Candidate.SystemBufferUcAddr = SystemBufferUcAddr;
        Candidate.OutputBufUcAddr = OutputBufUcAddr;
        Candidate.InputBufUcAddr = InputBufUcAddr;
        Candidate.DirectMdlUc = DirectMdl;
        Candidate.NeitherSharedHost = NeitherUserSharedHost;
        Candidate.NeitherInputHost = NeitherUserInputHost;
        Candidate.NeitherOutputHost = NeitherUserOutputHost;
        Candidate.Async = *AsyncParams;
    }

    CompletionMapInsert(IrpUcAddr, CompletionEvent, AsyncParams ? &Candidate : nullptr);

    Logger::Log("{CYN}IoManager::DispatchIoctl IOCTL=0x%08x Method=%u InLen=%u OutLen=%u TopDev=0x%llx Slots=%d -> 0x%llx{RESET}\n",
        IoControlCode, Method, InputLength, OutputLength, TopDevUc, (int)StackSlots, DispatchAddr);

    uint64_t ReplayTebUc = 0;
    const uint64_t CallerPid = ResolveReplayCallerPid();
    uint64_t CallerPebUc = 0;
    if (const auto* BaseEth = (const _ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
        if (BaseEth->Tcb.Process) {
            if (const auto* BaseProc = (const _EPROCESS*)UnicornMem::UcToHost((uint64_t)BaseEth->Tcb.Process)) {
                CallerPebUc = (uint64_t)OsLayout::GetProcessPeb(BaseProc);
            }
        }
    }
    if (IrpHost->RequestorMode == 1) {
        ReplayTebUc = EnsureSyntheticUserTeb(UnicornEmu::PrimaryEngine, CallerPid, 8ULL, CallerPebUc);
    }

    ThreadContext* DispatchThread = UnicornThread::CreateEx(
        DispatchAddr,
        TopDevUc,
        IrpUcAddr,
        0, 0,
        nullptr,
        true);

    if (!DispatchThread) {
        Logger::Log("{RED}IoManager::DispatchIoctl: failed to create dispatch thread{RESET}\n");
        CompletionMapRemove(IrpUcAddr);
        CloseHandle(CompletionEvent);
        if (DirectMdl && UnicornMem::IsTracked((uint64_t)DirectMdl)) h_IoFreeMdl(DirectMdl);
        IrpHost->MdlAddress = nullptr;
        if (Method == 0) {
            if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
        } else if (Method == 1 || Method == 2) {
            if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
            if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
        } else if (Method == 3) {
            if (NeitherUserSharedHost) {
                if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                _aligned_free(NeitherUserSharedHost);
            } else {
                if (NeitherUserInputHost) {
                    if (InputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, InputBufUcAddr);
                    _aligned_free(NeitherUserInputHost);
                }
                if (NeitherUserOutputHost) {
                    if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                    _aligned_free(NeitherUserOutputHost);
                }
            }
        }
        IoManager::FreeIrp(IrpUcAddr);
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        return Result;
    }
    IrpHost->Tail.Overlay.Thread = (_ETHREAD*)DispatchThread->EthreadUcAddr;
    if (ReplayTebUc && DispatchThread->EthreadHostPtr) {
        EnsureSyntheticUserTeb(UnicornEmu::PrimaryEngine, CallerPid, DispatchThread->ThreadId, CallerPebUc);
        DispatchThread->EthreadHostPtr->Tcb.Teb = (PVOID)ReplayTebUc;
    }

    UnicornThread::Resume(DispatchThread);

    WaitForIrpDispatchCompletion(
        IrpUcAddr, CompletionEvent, DispatchThread, KevlarGlobal::IoctlWaitTimeoutMs, Result,
        AsyncParams ? &Candidate : nullptr);

    if (Result.PendingDetached) {
        Logger::Log("{CYN}IoManager::DispatchIoctl IOCTL=0x%08x detached pending IRP=0x%llx{RESET}\n",
            IoControlCode, IrpUcAddr);
        return Result;
    }

    if (Method == 0 && OutputBuffer && OutputLength > 0) {
        ULONG CopyLen = (OutputLength < (ULONG)Result.Information) ? OutputLength : (ULONG)Result.Information;
        if (CopyLen > 0 && SystemBufferHost)
            memcpy(OutputBuffer, SystemBufferHost, CopyLen);
    } else if ((Method == 1 || Method == 2) && OutputBuffer && OutputLength > 0 && OutputBufUcAddr) {
        auto OutputHostPtr = UnicornMem::UcToHost(OutputBufUcAddr);
        ULONG CopyLen = (OutputLength < (ULONG)Result.Information) ? OutputLength : (ULONG)Result.Information;
        if (CopyLen > 0 && OutputHostPtr)
            memcpy(OutputBuffer, OutputHostPtr, CopyLen);
    } else if (Method == 3 && OutputBuffer && OutputLength > 0 && OutputBufUcAddr) {
        auto OutputHostPtr = UnicornMem::UcToHost(OutputBufUcAddr);
        ULONG CopyLen = (OutputLength < (ULONG)Result.Information) ? OutputLength : (ULONG)Result.Information;
        if (InPlaceNeither && DidXxteaEncrypt && Result.Status == 0 && OutputLength >= ActiveXxteaBytes && CopyLen < ActiveXxteaBytes)
            CopyLen = ActiveXxteaBytes;
        if (CopyLen > 0 && OutputHostPtr)
            memcpy(OutputBuffer, OutputHostPtr, CopyLen);
        if (DidXxteaEncrypt && OutputLength >= ActiveXxteaBytes && (Result.Status == 0 || Result.Information >= ActiveXxteaBytes))
            KevlarIoctlFraming::XxteaDecryptWords(OutputBuffer, ActiveXxteaBytes / 4u, ActiveXxteaRounds, FrameKey);
    }

    if (BytesReturned)
        *BytesReturned = (ULONG)Result.Information;

    CompletionMapRemove(IrpUcAddr);
    CloseHandle(CompletionEvent);
    if (DirectMdl && UnicornMem::IsTracked((uint64_t)DirectMdl)) h_IoFreeMdl(DirectMdl);
    IrpHost->MdlAddress = nullptr;
    if (Method == 0) {
        if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
    } else if (Method == 1 || Method == 2) {
        if (SystemBufferUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, SystemBufferUcAddr);
        if (OutputBufUcAddr) UnicornMem::FreePool(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
    }
    IoManager::FreeIrp(IrpUcAddr);
    if (Method == 3) {
        if (NeitherUserSharedHost) {
            if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
            _aligned_free(NeitherUserSharedHost);
        } else {
            if (NeitherUserInputHost) {
                if (InputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, InputBufUcAddr);
                _aligned_free(NeitherUserInputHost);
            }
            if (NeitherUserOutputHost) {
                if (OutputBufUcAddr) UnicornMem::FreeUsermode(UnicornEmu::PrimaryEngine, OutputBufUcAddr);
                _aligned_free(NeitherUserOutputHost);
            }
        }
    }

    Logger::Log("{CYN}IoManager::DispatchIoctl IOCTL=0x%08x result: Status=0x%08x Info=0x%llx%s{RESET}\n",
        IoControlCode, Result.Status, (uint64_t)Result.Information,
        Result.TimedOut ? " (TIMEOUT)" : "");

    return Result;
}

IoManager::DispatchResult IoManager::DispatchDeviceIoControlEx(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    ULONG IoControlCode,
    void* InputBuffer, ULONG InputLength,
    void* OutputBuffer, ULONG OutputLength,
    ULONG* BytesReturned,
    bool InPlaceNeither,
    uint64_t* OutBufferUcAddr,
    ULONG XxteaBytes,
    ULONG XxteaRounds,
    const KevlarIoctlFraming::XxteaSeedConfig* XxteaSeed,
    const AsyncGuestIoParams* AsyncParams)
{
    __try {
        return DispatchDeviceIoControlSeh(DeviceObjUcAddr, FileObjUcAddr,
            IoControlCode, InputBuffer, InputLength, OutputBuffer, OutputLength, BytesReturned,
            InPlaceNeither, OutBufferUcAddr, XxteaBytes, XxteaRounds, XxteaSeed, AsyncParams);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IoManager::DispatchIoctl IOCTL=0x%08x: exception 0x%08x{RESET}\n",
            IoControlCode, GetExceptionCode());
        DispatchResult Result = {};
        Result.Status = KEVLAR_STATUS_INTERNAL_ERROR;
        if (BytesReturned)
            *BytesReturned = 0;
        if (OutBufferUcAddr)
            *OutBufferUcAddr = 0;
        return Result;
    }
}

IoManager::DispatchResult IoManager::DispatchDeviceIoControl(
    uint64_t DeviceObjUcAddr, uint64_t FileObjUcAddr,
    ULONG IoControlCode,
    void* InputBuffer, ULONG InputLength,
    void* OutputBuffer, ULONG OutputLength,
    ULONG* BytesReturned,
    const AsyncGuestIoParams* AsyncParams)
{
    return DispatchDeviceIoControlEx(
        DeviceObjUcAddr, FileObjUcAddr,
        IoControlCode, InputBuffer, InputLength,
        OutputBuffer, OutputLength, BytesReturned,
        false, nullptr, 0, 0, nullptr, AsyncParams);
}
