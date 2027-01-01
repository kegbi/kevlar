#include "include/unaligned_io.h"
#include "core/process/unicorn_threading.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_backend.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_partition.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/dirty_page_tracker.h"
#include "core/memory/guest_page_tables.h"
#include "host/config/kevlar_telemetry.h"
#include "api/nt/nt_memory.h"
#include "api/ps/ps_notify.h"
#include "api/ps/ps_process.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_sync.h"
#include "core/object/handle_manager.h"
#include "host/config/config.h"
#include "host/providers/ntoskrnl_provider.h"
#include "include/ntoskrnl_struct.h"
#include "core/loader/environment.h"
#include "core/loader/os_layout.h"
#include "core/exec/timing_spoof.h"
#include "core/debug/gdb_stub.h"
#include <Logger/Logger.h>
#include <algorithm>
#include <malloc.h>
#include <cstdio>
#include <ostream>
#include <vector>

namespace UnicornThread {
    std::unordered_map<DWORD, ThreadContext*> ThreadMap;
    std::unordered_map<uint64_t, ThreadContext*> ThreadByIdMap;
    std::mutex ThreadLock;
    std::atomic<uint32_t> ActiveRunningWorkerCount{ 0 };
    uint64_t NextThreadId = 0x100;
    uint64_t NextEthreadAddr = 0xFFFFF80600000000ULL;
    uint64_t NextStackAddr = 0xFFFFF71000000000ULL;
}

static thread_local ThreadContext* TlsContext = nullptr;
static thread_local uc_engine* TlsEngineOverride = nullptr;
static std::vector<ThreadContext*> gSnapshotThreads;

static DWORD ThreadEntryCore(ThreadStartInfo* Info) {
    auto Ctx = Info->Context;
    char ThreadReason[128] = {};
    snprintf(ThreadReason, sizeof(ThreadReason), "worker_tid=%llu start=0x%llx", Ctx->ThreadId, Info->StartRoutine);
    Logger::MarkThreadStart(ThreadReason);

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    TlsContext = Ctx;
    UnicornThread::ScopedActiveWorker WorkerGuard;

    {
        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
        UnicornThread::ThreadMap[GetCurrentThreadId()] = Ctx;
        Ctx->Running = true;
    }

    if (Ctx->Terminated.load(std::memory_order_acquire) || KevlarGlobal::StopRequested) {
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            Ctx->Running = false;
            Ctx->Finished.store(true, std::memory_order_release);
            DWORD SelfOsTid = GetCurrentThreadId();
            auto MapIt = UnicornThread::ThreadMap.find(SelfOsTid);
            if (MapIt != UnicornThread::ThreadMap.end() && MapIt->second == Ctx) {
                UnicornThread::ThreadMap.erase(MapIt);
            }
        }
        Logger::MarkThreadEnd("worker_aborted_before_engine");
        delete Info;
        return 0;
    }

    if (!Info->Engine) {
        uc_engine* NewEngine = UnicornEmu::CreateEngine(UnicornEmu::kTransientTcgBufferSize);
        if (!NewEngine) {
            Logger::Log("{RED}Thread::Create[%llu] async CreateEngine FAILED{RESET}\n", Ctx->ThreadId);
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                Ctx->Running = false;
                Ctx->Finished.store(true, std::memory_order_release);
                DWORD SelfOsTid = GetCurrentThreadId();
                auto MapIt = UnicornThread::ThreadMap.find(SelfOsTid);
                if (MapIt != UnicornThread::ThreadMap.end() && MapIt->second == Ctx) {
                    UnicornThread::ThreadMap.erase(MapIt);
                }
            }
            Logger::MarkThreadEnd("worker_engine_failed");
            delete Info;
            return 0;
        }
        uc_reg_write(NewEngine, UC_X86_REG_GS_BASE, &Ctx->KpcrUcAddr);
        UnicornEmu::SetEngineMsrValue(NewEngine, 0xC0000103u, (uint64_t)Info->WorkerCpuNum);
        UnicornEmu::SetEngineMsrValue(NewEngine, 0x1Bu, (Info->WorkerCpuNum == 0) ? 0xFEE00D00ULL : 0xFEE00C00ULL);
        GdbStub::AttachEngine(NewEngine, Ctx->ThreadId);
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            Ctx->Engine = NewEngine;
            Info->Engine = NewEngine;
        }
        if (Ctx->Terminated.load(std::memory_order_acquire) || KevlarGlobal::StopRequested) {
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                Ctx->Running = false;
                Ctx->Finished.store(true, std::memory_order_release);
                DWORD SelfOsTid = GetCurrentThreadId();
                auto MapIt = UnicornThread::ThreadMap.find(SelfOsTid);
                if (MapIt != UnicornThread::ThreadMap.end() && MapIt->second == Ctx) {
                    UnicornThread::ThreadMap.erase(MapIt);
                }
            }
            Logger::MarkThreadEnd("worker_aborted_after_engine");
            delete Info;
            return 0;
        }
    }

    uint64_t Rcx = Info->StartContext;
    uc_reg_write(Info->Engine, UC_X86_REG_RCX, &Rcx);

    if (Info->NumArgs >= 2) {
        uc_reg_write(Info->Engine, UC_X86_REG_RDX, &Info->Arg2);
    }
    if (Info->NumArgs >= 3) {
        uc_reg_write(Info->Engine, UC_X86_REG_R8, &Info->Arg3);
    }
    if (Info->NumArgs >= 4) {
        uc_reg_write(Info->Engine, UC_X86_REG_R9, &Info->Arg4);
    }

    uint64_t Rsp = Ctx->StackBase + Ctx->StackSize - 0x100;
    uint64_t RetAddr = SENTINEL_RET_ADDR;
    Rsp -= 8;
    uc_mem_write(Info->Engine, Rsp, &RetAddr, 8);
    uc_reg_write(Info->Engine, UC_X86_REG_RSP, &Rsp);
    uint64_t Rflags = 0x10286;
    uc_reg_write(Info->Engine, UC_X86_REG_RFLAGS, &Rflags);

    Logger::Log("{MAG}Thread %llu starting at 0x%llx{RESET}\n", Ctx->ThreadId, Info->StartRoutine);

    auto& SseFault = UnicornEmu::GetPendingSseFault();
    SseFault.Active = false;
    UnicornEmu::GetPendingSehResume() = {};
    uint64_t ThreadCurRip = Info->StartRoutine;
    uc_err Err = UC_ERR_OK;
    bool SkipUnicornLoop = false;

    if (KevlarGlobal::UseWhpBackend && !GdbStub::IsActive() &&
        !Ctx->Terminated.load(std::memory_order_acquire) && !KevlarGlobal::StopRequested) {
        KevlarBackend::UnicornBackend UcBackend(Info->Engine);
        KevlarBackend::WhpBackend Whp(Info->Engine, KevlarGlobal::WhpAllowFallbackToUnicorn, /*PreferVp0=*/false);
        Whp.SetExternalStopFlag(&Ctx->Terminated);
        if (Whp.Initialize()) {
            Ctx->ActiveWhpVp.store(Whp.GetVpIndex(), std::memory_order_release);
            KevlarBackend::GuestCpuState InitState{};
            if (UcBackend.ExportState(InitState) && Whp.ImportState(InitState)) {
                const auto Slice = Whp.RunSlice(ThreadCurRip, SENTINEL_RET_ADDR, 0, 0);
                KevlarBackend::GuestCpuState OutState{};
                if (Whp.ExportState(OutState)) {
                    UcBackend.ImportState(OutState);
                }
                if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
                    KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(*Tracker);
                }
                Ctx->ActiveWhpVp.store(0xFFFFFFFFu, std::memory_order_release);
                if (Ctx->Terminated.load(std::memory_order_acquire)) {
                    uint64_t ExitVal = (uint64_t)(uint32_t)Ctx->ExitStatus;
                    uc_reg_write(Info->Engine, UC_X86_REG_RAX, &ExitVal);
                    Err = UC_ERR_OK;
                    SkipUnicornLoop = true;
                } else if (Slice.Reason == KevlarBackend::RunExitReason::Completed ||
                           Slice.Reason == KevlarBackend::RunExitReason::Stopped ||
                           KevlarGlobal::StopRequested) {
                    Err = UC_ERR_OK;
                    SkipUnicornLoop = true;
                } else if (Slice.Reason == KevlarBackend::RunExitReason::SwitchToUnicorn &&
                           KevlarGlobal::WhpAllowFallbackToUnicorn) {
                    if (Slice.ExitRip != 0) ThreadCurRip = Slice.ExitRip;
                    KevlarTelemetry::IncrementBackendSwitches();
                    KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
                    KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
                } else {
                    Err = UC_ERR_EXCEPTION;
                    SkipUnicornLoop = true;
                }
            } else {
                Ctx->ActiveWhpVp.store(0xFFFFFFFFu, std::memory_order_release);
                if (!KevlarGlobal::WhpAllowFallbackToUnicorn) {
                    Err = UC_ERR_EXCEPTION;
                    SkipUnicornLoop = true;
                }
            }
        } else if (!KevlarGlobal::WhpAllowFallbackToUnicorn) {
            Err = UC_ERR_EXCEPTION;
            SkipUnicornLoop = true;
        }
    }

    if (!SkipUnicornLoop) {
        KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
        KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
    }

    for (; !SkipUnicornLoop;) {
        if (Ctx->Terminated.load(std::memory_order_acquire) || KevlarGlobal::StopRequested) {
            break;
        }
        {
            GdbStub::ScopedGuestExec GuestGuard(Info->Engine);
            Err = uc_emu_start(Info->Engine, ThreadCurRip, SENTINEL_RET_ADDR, 0, 0);
        }
        if (Ctx->Terminated.load(std::memory_order_acquire)) {
            uint64_t ExitVal = (uint64_t)(uint32_t)Ctx->ExitStatus;
            uc_reg_write(Info->Engine, UC_X86_REG_RAX, &ExitVal);
            Err = UC_ERR_OK;
            break;
        }
        if (KevlarGlobal::StopRequested) {
            break;
        }
        if (UnicornEmu::ConsumePendingSehResume(Info->Engine, ThreadCurRip)) {
            continue;
        }
        if (SseFault.Active) {
            SseFault.Active = false;
            uc_reg_write(Info->Engine, UC_X86_REG_RIP, &SseFault.FaultRip);
            if (SehDispatch::DispatchException(Info->Engine, SseFault.ExceptionCode, SseFault.MemAddr)) {
                uc_reg_read(Info->Engine, UC_X86_REG_RIP, &ThreadCurRip);
                Err = UC_ERR_OK;
                continue;
            }
            if (GdbStub::IsActive()) {
                bool Redirected = false;
                uint64_t NewRip = 0;
                GdbStub::NotifyTrap(Info->Engine, SseFault.FaultRip, 11 /*SIGSEGV*/, &Redirected, &NewRip);
                if (Redirected && !KevlarGlobal::StopRequested) {
                    UnicornEmu::ConsumePendingSehResume(Info->Engine, ThreadCurRip);
                    ThreadCurRip = NewRip;
                    Err = UC_ERR_OK;
                    continue;
                }
            }
            break;
        }
        if (Err == UC_ERR_INSN_INVALID) {
            uint64_t CurrentRip = 0;
            uc_reg_read(Info->Engine, UC_X86_REG_RIP, &CurrentRip);
            InsnEmulator::GetPendingInsnFault() = {};
            if (InsnEmulator::TryEmulate(Info->Engine, CurrentRip)) {
                uc_reg_read(Info->Engine, UC_X86_REG_RIP, &ThreadCurRip);
                Err = UC_ERR_OK;
                continue;
            }
            auto& InsnFault = InsnEmulator::GetPendingInsnFault();
            if (InsnFault.Active) {
                uint32_t Code = InsnFault.ExceptionCode;
                uint64_t FaultAddr = InsnFault.FaultAddress;
                uint64_t AccType = InsnFault.AccessType;
                InsnFault = {};
                if (SehDispatch::DispatchException(Info->Engine, Code, FaultAddr, AccType)) {
                    uc_reg_read(Info->Engine, UC_X86_REG_RIP, &ThreadCurRip);
                    Err = UC_ERR_OK;
                    continue;
                }
                if (GdbStub::IsActive()) {
                    uint8_t Sig = (Code == STATUS_SINGLE_STEP_EX || Code == STATUS_BREAKPOINT_EX)
                        ? 5u
                        : ((Code == STATUS_ILLEGAL_INSTRUCTION_EX || Code == STATUS_PRIVILEGED_INSTRUCTION) ? 4u : 11u);
                    bool Redirected = false;
                    uint64_t NewRip = 0;
                    GdbStub::NotifyTrap(Info->Engine, CurrentRip, Sig, &Redirected, &NewRip);
                    if (Redirected && !KevlarGlobal::StopRequested) {
                        UnicornEmu::ConsumePendingSehResume(Info->Engine, ThreadCurRip);
                        ThreadCurRip = NewRip;
                        Err = UC_ERR_OK;
                        continue;
                    }
                }
                break;
            }
            if (SehDispatch::DispatchException(Info->Engine, STATUS_ILLEGAL_INSTRUCTION_EX, 0)) {
                uc_reg_read(Info->Engine, UC_X86_REG_RIP, &ThreadCurRip);
                Logger::Log("{CYN}Thread %llu INSN_INVALID (#UD): SEH accepted 0x%08x at 0x%llx -> resume at 0x%llx{RESET}\n",
                    Ctx->ThreadId, STATUS_ILLEGAL_INSTRUCTION_EX, CurrentRip, ThreadCurRip);
                Err = UC_ERR_OK;
                continue;
            }
            if (GdbStub::IsActive()) {
                bool Redirected = false;
                uint64_t NewRip = 0;
                GdbStub::NotifyTrap(Info->Engine, CurrentRip, 4 /*SIGILL*/, &Redirected, &NewRip);
                if (Redirected && !KevlarGlobal::StopRequested) {
                    UnicornEmu::ConsumePendingSehResume(Info->Engine, ThreadCurRip);
                    ThreadCurRip = NewRip;
                    Err = UC_ERR_OK;
                    continue;
                }
            }
        }
        break;
    }

    if (Err != UC_ERR_OK && !Ctx->Terminated.load(std::memory_order_acquire)) {
        uint64_t CrashRip = 0;
        uc_reg_read(Info->Engine, UC_X86_REG_RIP, &CrashRip);
        Logger::Log("{RED}Thread %llu emulation error at RIP=0x%llx: %s{RESET}\n", Ctx->ThreadId, CrashRip, uc_strerror(Err));
    }

    uint64_t Rax = 0;
    uc_reg_read(Info->Engine, UC_X86_REG_RAX, &Rax);
    const bool ForceAborted = Ctx->ForceAbort.load(std::memory_order_acquire);
    if (!ForceAborted && Ctx->EthreadUcAddr) {
        KeRundownThreadApcs(Ctx->EthreadUcAddr);
    }
    if (!ForceAborted && !KevlarGlobal::StopRequested && Ctx->NotifyOnExit.exchange(false, std::memory_order_acq_rel)) {
        PsNotifyManager::DispatchThreadNotify(Ctx->OwnerPid, Ctx->ThreadId, false, true);
    }
    {
        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
        Ctx->ExitStatus = (NTSTATUS)(uint32_t)Rax;
        Ctx->Running = false;
        Ctx->Finished.store(true, std::memory_order_release);
        DWORD SelfOsTid = GetCurrentThreadId();
        auto MapIt = UnicornThread::ThreadMap.find(SelfOsTid);
        if (MapIt != UnicornThread::ThreadMap.end() && MapIt->second == Ctx) {
            UnicornThread::ThreadMap.erase(MapIt);
        }
    }
    if (Ctx->EthreadUcAddr) {
        KeAbandonThreadMutants(Ctx->EthreadUcAddr);
    }
    if (Ctx->EthreadHostPtr) {
        Ctx->EthreadHostPtr->Tcb.State = 4; // Terminated
        Ctx->EthreadHostPtr->Tcb.Header.SignalState = 1;
    }

    Logger::Log("{MAG}Thread %llu finished with 0x%llx{RESET}\n", Ctx->ThreadId, Rax);
    Logger::MarkThreadEnd("worker_return");

    delete Info;
    return 0;
}

static void MarkWorkerCrashed(ThreadContext* Ctx) {
    if (!Ctx) return;
    std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
    Ctx->Running = false;
    Ctx->Finished.store(true, std::memory_order_release);
}

static DWORD WINAPI ThreadEntryPoint(LPVOID Param) {
    auto* Info = (ThreadStartInfo*)Param;
    ThreadContext* Ctx = Info ? Info->Context : nullptr;
    __try {
        return ThreadEntryCore(Info);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}CRASH in worker thread! Exception code: 0x%08x{RESET}\n", GetExceptionCode());
        MarkWorkerCrashed(Ctx);
    }
    return 0;
}

static ThreadContext* CreateThreadInternal(
    uint64_t StartRoutine, uint64_t Arg1, uint64_t Arg2, uint64_t Arg3, uint64_t Arg4,
    int NumArgs, PHANDLE OutHandle, bool StartSuspended = false, uint64_t OwnerPid = 4, bool FireThreadNotify = false)
{
    auto CallerEngine = UnicornThread::GetCurrentEngine();
    if (!CallerEngine) CallerEngine = UnicornEmu::PrimaryEngine;

    uint64_t EthreadUc = UnicornMem::AllocateVariable(CallerEngine, sizeof(_ETHREAD), "ETHREAD");
    auto* EthreadHost = (_ETHREAD*)UnicornMem::UcToHost(EthreadUc);
    if (!EthreadUc || !EthreadHost) {
        Logger::Log("{RED}Thread::Create FAILED to allocate ETHREAD{RESET}\n");
        return nullptr;
    }

    auto* StackHost = (void*)_aligned_malloc((size_t)THREAD_STACK_SIZE_UC, 0x1000);
    auto* PerThreadKpcr = (uint8_t*)_aligned_malloc(0x10000, 0x1000);
    if (!StackHost || !PerThreadKpcr) {
        if (StackHost) _aligned_free(StackHost);
        if (PerThreadKpcr) _aligned_free(PerThreadKpcr);
        if (UnicornMem::IsTracked(EthreadUc)) {
            UnicornMem::FreePool(CallerEngine, EthreadUc);
        }
        Logger::Log("{RED}Thread::Create _aligned_malloc FAILED for stack/KPCR{RESET}\n");
        return nullptr;
    }
    memset(StackHost, 0, (size_t)THREAD_STACK_SIZE_UC);
    memset(PerThreadKpcr, 0, 0x10000);

    uint64_t AssignedTid = 0;
    uint64_t AssignedStackBase = 0;
    uint64_t ThreadKpcrAddr = 0;
    {
        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
        AssignedTid = UnicornThread::NextThreadId++;
        AssignedStackBase = UnicornThread::NextStackAddr;
        UnicornThread::NextStackAddr += THREAD_STACK_SIZE_UC + 0x1000;
        ThreadKpcrAddr = UnicornThread::NextEthreadAddr;
        UnicornThread::NextEthreadAddr += 0x10000;
    }

    auto* Ctx = new ThreadContext();
    Ctx->ThreadId = AssignedTid;
    Ctx->EthreadUcAddr = EthreadUc;
    Ctx->EthreadHostPtr = EthreadHost;
    Ctx->StartRoutine = StartRoutine;
    Ctx->StartContext = Arg1;
    Ctx->OwnerPid = OwnerPid ? OwnerPid : 4ULL;
    Ctx->StackBase = AssignedStackBase;
    Ctx->StackSize = THREAD_STACK_SIZE_UC;
    Ctx->StackHostPtr = StackHost;
    Ctx->KpcrUcAddr = ThreadKpcrAddr;
    Ctx->KpcrHostPtr = PerThreadKpcr;

    uint64_t OwnerEprocUc = EPROCESS_BASE_UC;
    if (Ctx->OwnerPid != 4ULL) {
        _EPROCESS* FoundProc = nullptr;
        if (LookupProcessByProcessIdInternal((HANDLE)(uintptr_t)Ctx->OwnerPid, &FoundProc) >= 0 && FoundProc) {
            OwnerEprocUc = (uint64_t)FoundProc;
        }
    }

    memset(EthreadHost, 0, sizeof(_ETHREAD));
    EthreadHost->Tcb.Header.Type = 6; // ThreadObject
    EthreadHost->Tcb.Process = (_KPROCESS*)OwnerEprocUc;
    EthreadHost->Tcb.ApcState.Process = (_KPROCESS*)OwnerEprocUc;
    OsLayout::SetThreadCid(EthreadHost, Ctx->OwnerPid, Ctx->ThreadId);
    OsLayout::SetThreadStartAddress(EthreadHost, StartRoutine);
    EthreadHost->Tcb.PreviousMode = 0;
    EthreadHost->Tcb.State = 1;
    EthreadHost->Tcb.MiscFlags |= 0x4400; // SystemThread (0x400) | ApcQueueable (0x4000)
    EthreadHost->Tcb.InitialStack = (void*)(Ctx->StackBase + Ctx->StackSize);
    EthreadHost->Tcb.StackBase = (void*)(Ctx->StackBase + Ctx->StackSize);
    EthreadHost->Tcb.StackLimit = (void*)Ctx->StackBase;

    uint64_t WlhUcAddr = Ctx->EthreadUcAddr + offsetof(_ETHREAD, Tcb.Header.WaitListHead);
    EthreadHost->Tcb.Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUcAddr;
    EthreadHost->Tcb.Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUcAddr;
    uint64_t ApcList0UcAddr = Ctx->EthreadUcAddr + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]);
    EthreadHost->Tcb.ApcState.ApcListHead[0].Flink = (PLIST_ENTRY)ApcList0UcAddr;
    EthreadHost->Tcb.ApcState.ApcListHead[0].Blink = (PLIST_ENTRY)ApcList0UcAddr;
    uint64_t ApcList1UcAddr = Ctx->EthreadUcAddr + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]);
    EthreadHost->Tcb.ApcState.ApcListHead[1].Flink = (PLIST_ENTRY)ApcList1UcAddr;
    EthreadHost->Tcb.ApcState.ApcListHead[1].Blink = (PLIST_ENTRY)ApcList1UcAddr;

    // Populate full per-thread KPCR + embedded _KPRCB (+0x180)
    memcpy(PerThreadKpcr, &FakeKPCR, sizeof(_KPCR));
    size_t KprcbCopySize = sizeof(_KPRCB);
    if (KprcbCopySize > 0x10000 - 0x180) KprcbCopySize = 0x10000 - 0x180;
    memcpy(PerThreadKpcr + 0x180, &FakeCPU, KprcbCopySize);

    uint64_t KprcbAddr = ThreadKpcrAddr + 0x180;
    uint64_t IdtAddr = IDT_BASE_UC;
    uint64_t GdtAddr = GDT_BASE_UC;
    uint32_t VirtCpuCount = KevlarGlobal::GetVirtualProcessorCount();
    if (VirtCpuCount == 0) VirtCpuCount = 1;
    static std::atomic<uint32_t> NextWorkerCpuOrd{ 1 };
    uint32_t WorkerCpuNum = NextWorkerCpuOrd.fetch_add(1, std::memory_order_relaxed) % VirtCpuCount;

    WriteLe<uint64_t>(PerThreadKpcr + 0x00, static_cast<uint64_t>(GdtAddr));                        // GdtBase
    WriteLe<uint64_t>(PerThreadKpcr + 0x08, static_cast<uint64_t>(Ctx->StackBase + Ctx->StackSize));// NtTib.StackBase
    WriteLe<uint64_t>(PerThreadKpcr + 0x10, static_cast<uint64_t>(Ctx->StackBase));                 // NtTib.StackLimit
    WriteLe<uint64_t>(PerThreadKpcr + 0x18, static_cast<uint64_t>(ThreadKpcrAddr));                 // Self
    WriteLe<uint64_t>(PerThreadKpcr + 0x20, static_cast<uint64_t>(KprcbAddr));                      // CurrentPrcb
    WriteLe<uint64_t>(PerThreadKpcr + 0x28, static_cast<uint64_t>(KPCR_LOCK_ARRAY_UC));             // LockArray
    WriteLe<uint64_t>(PerThreadKpcr + 0x38, static_cast<uint64_t>(IdtAddr));                        // IdtBase
    PerThreadKpcr[0x52] = (uint8_t)WorkerCpuNum;                         // ObsoleteNumber
    PerThreadKpcr[0x184] = (uint8_t)WorkerCpuNum;                        // Prcb.LegacyNumber
    WriteLe<uint64_t>(PerThreadKpcr + 0x188, static_cast<uint64_t>(Ctx->EthreadUcAddr));            // Prcb.CurrentThread
    WriteLe<uint64_t>(PerThreadKpcr + 0x198, static_cast<uint64_t>(Ctx->EthreadUcAddr));            // Prcb.IdleThread
    WriteLe<uint32_t>(PerThreadKpcr + 0x1A4, static_cast<uint32_t>(WorkerCpuNum));                  // Prcb.Number
    WriteLe<uint64_t>(PerThreadKpcr + 0x1A8, static_cast<uint64_t>(Ctx->StackBase + Ctx->StackSize)); // Prcb.RspBase
    WriteLe<uint64_t>(PerThreadKpcr + 0x248, static_cast<uint64_t>((1ULL << (WorkerCpuNum & 63u))));// Prcb.GroupSetMember
    PerThreadKpcr[0x251] = (uint8_t)WorkerCpuNum;                        // Prcb.GroupIndex
    WriteLe<uint32_t>(PerThreadKpcr + 0x254, static_cast<uint32_t>(WorkerCpuNum));                  // Prcb.InitialApicId
    OsLayout::InitKprcbLockQueue(PerThreadKpcr, UnicornEmu::GetEffectiveLockQueueBaseUc());

    UnicornMem::TrackExisting(Ctx->StackBase, StackHost, THREAD_STACK_SIZE_UC, "ThreadStack");
    UnicornMem::TrackExisting(ThreadKpcrAddr, PerThreadKpcr, 0x10000, "ThreadKPCR");
    UnicornEmu::RegisterKstructWatch(CallerEngine, EthreadUc, sizeof(_ETHREAD), "ETHREAD." + std::to_string(AssignedTid));
    {
        std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
        UnicornEmu::MappedRegions.push_back({ Ctx->StackBase, THREAD_STACK_SIZE_UC, StackHost, "ThreadStack", UC_PROT_ALL });
        UnicornEmu::MappedRegions.push_back({ ThreadKpcrAddr, 0x10000, PerThreadKpcr, "ThreadKPCR", UC_PROT_ALL });
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_mem_map_ptr(UnicornEmu::PrimaryEngine, Ctx->StackBase, THREAD_STACK_SIZE_UC, UC_PROT_ALL, StackHost);
        uc_mem_map_ptr(UnicornEmu::PrimaryEngine, ThreadKpcrAddr, 0x10000, UC_PROT_ALL, PerThreadKpcr);
    }

    auto RollbackThreadCreation = [&]() {
        {
            std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
            UnicornEmu::MappedRegions.erase(
                std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                    [&](const MemoryRegion& R) {
                        return R.UcBase == Ctx->StackBase || R.UcBase == ThreadKpcrAddr;
                    }),
                UnicornEmu::MappedRegions.end());
            UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
            UnicornEmu::NotifyMappedRegionsMutated();
        }
        UnicornMem::Untrack(Ctx->StackBase);
        UnicornMem::Untrack(ThreadKpcrAddr);
        if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            uc_mem_unmap(UnicornEmu::PrimaryEngine, Ctx->StackBase, THREAD_STACK_SIZE_UC);
            uc_mem_unmap(UnicornEmu::PrimaryEngine, ThreadKpcrAddr, 0x10000);
        }
        UnicornMem::QuarantineHostBuffer(CallerEngine, StackHost, THREAD_STACK_SIZE_UC);
        UnicornMem::QuarantineHostBuffer(CallerEngine, PerThreadKpcr, 0x10000);
        UnicornEmu::UnregisterKstructWatch(EthreadUc);
        if (UnicornMem::IsTracked(EthreadUc)) {
            UnicornMem::FreePool(CallerEngine, EthreadUc);
        }
    };

    Ctx->WorkerCpuNum = WorkerCpuNum;
    if (GdbStub::IsActive()) {
        Ctx->Engine = UnicornEmu::CreateEngine(UnicornEmu::kTransientTcgBufferSize);
        if (!Ctx->Engine) {
            Logger::Log("{RED}Thread::Create[%llu] CreateEngine FAILED{RESET}\n", Ctx->ThreadId);
            RollbackThreadCreation();
            delete Ctx;
            return nullptr;
        }

        uc_reg_write(Ctx->Engine, UC_X86_REG_GS_BASE, &ThreadKpcrAddr);
        UnicornEmu::SetEngineMsrValue(Ctx->Engine, 0xC0000103u, (uint64_t)WorkerCpuNum);
        UnicornEmu::SetEngineMsrValue(Ctx->Engine, 0x1Bu, (WorkerCpuNum == 0) ? 0xFEE00D00ULL : 0xFEE00C00ULL);
        GdbStub::AttachEngine(Ctx->Engine, Ctx->ThreadId);
    }

    auto* StartInfo = new ThreadStartInfo();
    StartInfo->Engine = Ctx->Engine;
    StartInfo->StartRoutine = StartRoutine;
    StartInfo->StartContext = Arg1;
    StartInfo->Context = Ctx;
    StartInfo->Arg2 = Arg2;
    StartInfo->Arg3 = Arg3;
    StartInfo->Arg4 = Arg4;
    StartInfo->NumArgs = NumArgs;
    StartInfo->WorkerCpuNum = WorkerCpuNum;

    if (OutHandle) {
        HANDLE TidHandle = (HANDLE)(uintptr_t)Ctx->ThreadId;
        UnicornMem::WriteGuestBytes(CallerEngine, (uint64_t)OutHandle, &TidHandle, sizeof(TidHandle));
    }

    {
        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
        Ctx->Running = true;
        UnicornThread::ThreadByIdMap[Ctx->ThreadId] = Ctx;
    }

    Ctx->HostThread = CreateThread(nullptr, 0, ThreadEntryPoint, StartInfo, CREATE_SUSPENDED, &Ctx->HostThreadId);
    if (!Ctx->HostThread) {
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            Ctx->Running = false;
            Ctx->Finished.store(true, std::memory_order_release);
            UnicornThread::ThreadByIdMap.erase(Ctx->ThreadId);
        }
        delete StartInfo;
        GdbStub::DetachEngine(Ctx->Engine);
        UnicornEmu::ClearEngineIrql(Ctx->Engine);
        UnicornEmu::ClearEngineMsrs(Ctx->Engine);
        GuestPageTables::InvalidateEngineSelfRefMappings(Ctx->Engine, false);
        ProcessVmManager::DetachEngine(Ctx->Engine);
        {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            uc_close(Ctx->Engine);
        }
        RollbackThreadCreation();
        delete Ctx;
        return nullptr;
    }

    HandleManager::RegisterOwnedHostHandle(Ctx->HostThread);
    HandleManager::SetMap((uintptr_t)Ctx->EthreadUcAddr, (uintptr_t)Ctx->HostThread);
    HandleManager::SetMap((uintptr_t)Ctx->ThreadId, (uintptr_t)Ctx->HostThread);
    {
        std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
        Environment::ThreadManager::environment_threads[(uintptr_t)Ctx->HostThread] = Ctx->EthreadHostPtr;
        Environment::ThreadManager::environment_threads[(uintptr_t)Ctx->ThreadId] = Ctx->EthreadHostPtr;
    }

    if (FireThreadNotify) {
        Ctx->NotifyOnExit.store(true, std::memory_order_release);
        PsNotifyManager::DispatchThreadNotify(Ctx->OwnerPid, Ctx->ThreadId, true, true);
    }

    if (!StartSuspended) {
        ResumeThread(Ctx->HostThread);
    }

    Logger::Log("{MAG}Created thread %llu (%d-arg): routine=0x%llx arg1=0x%llx ethread=0x%llx kpcr=0x%llx{RESET}\n",
        Ctx->ThreadId, NumArgs, StartRoutine, Arg1, Ctx->EthreadUcAddr, ThreadKpcrAddr);
    return Ctx;
}

ThreadContext* UnicornThread::Create(uint64_t StartRoutine, uint64_t StartContext, PHANDLE OutHandle, uint64_t OwnerPid, bool FireThreadNotify) {
    return CreateThreadInternal(StartRoutine, StartContext, 0, 0, 0, 1, OutHandle, false, OwnerPid, FireThreadNotify);
}

ThreadContext* UnicornThread::CreateEx(uint64_t StartRoutine, uint64_t Arg1, uint64_t Arg2, uint64_t Arg3, uint64_t Arg4, PHANDLE OutHandle, bool StartSuspended) {
    uint64_t OwnerPid = 4ULL;
    if (const auto* BaseThr = (const _ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
        uint64_t CidPid = (uint64_t)(uintptr_t)OsLayout::GetThreadCidProcess(BaseThr);
        if (CidPid != 0) OwnerPid = CidPid;
    }
    return CreateThreadInternal(StartRoutine, Arg1, Arg2, Arg3, Arg4, 4, OutHandle, StartSuspended, OwnerPid);
}

void UnicornThread::Resume(ThreadContext* Ctx) {
    if (Ctx && Ctx->HostThread) {
        ResumeThread(Ctx->HostThread);
    }
}

void UnicornThread::Terminate(ThreadContext* Ctx, NTSTATUS ExitStatus) {
    if (!Ctx) return;
    Ctx->ExitStatus = ExitStatus;
    Ctx->ForceAbort.store(true, std::memory_order_release);
    Ctx->Terminated.store(true, std::memory_order_release);
    {
        uc_engine* Eng = nullptr;
        {
            std::lock_guard<std::mutex> Lock(ThreadLock);
            Eng = Ctx->Engine;
        }
        if (Ctx->Running && Eng) {
            uc_emu_stop(Eng);
        }
    }
    if (const uint32_t WhpVp = Ctx->ActiveWhpVp.load(std::memory_order_acquire); WhpVp != 0xFFFFFFFFu) {
        KevlarBackend::WhpSharedPartition::Instance().CancelVp(WhpVp);
    }
    if (Ctx->HostThreadId != 0) {
        KevlarBackend::CancelWhpBackendsForOsTid(Ctx->HostThreadId);
        UnicornEmu::StopTransientEnginesForOsTid(Ctx->HostThreadId);
    }

    bool ExitedCleanly = true;
    if (Ctx->HostThread) {
        DWORD WaitRes = WaitForSingleObject(Ctx->HostThread, 5000);
        if (WaitRes != WAIT_OBJECT_0 && Ctx->HostThreadId != 0) {
            uc_engine* Eng = nullptr;
            {
                std::lock_guard<std::mutex> Lock(ThreadLock);
                Eng = Ctx->Engine;
            }
            if (Eng) uc_emu_stop(Eng);
            UnicornEmu::StopTransientEnginesForOsTid(Ctx->HostThreadId);
            WaitRes = WaitForSingleObject(Ctx->HostThread, 2000);
        }
        ExitedCleanly = (WaitRes == WAIT_OBJECT_0);
    }
    if (!ExitedCleanly) {
        Logger::Log("{YEL}UnicornThread::Terminate: thread %llu (os_tid=%lu) did not exit within timeout; deferring resource teardown to prevent UAF{RESET}\n",
            Ctx->ThreadId, (unsigned long)Ctx->HostThreadId);
        HANDLE SavedHostThread = Ctx->HostThread;
        {
            std::lock_guard<std::mutex> Lock(ThreadLock);
            Ctx->Running = false;
            Ctx->HostThread = nullptr;
            ThreadByIdMap.erase(Ctx->ThreadId);
            gSnapshotThreads.erase(
                std::remove(gSnapshotThreads.begin(), gSnapshotThreads.end(), Ctx),
                gSnapshotThreads.end());
        }
        {
            std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
            if (SavedHostThread) Environment::ThreadManager::environment_threads.erase((uintptr_t)SavedHostThread);
            Environment::ThreadManager::environment_threads.erase((uintptr_t)Ctx->ThreadId);
        }
        if (SavedHostThread) {
            if (Ctx->EthreadUcAddr) HandleManager::RemoveMap((uintptr_t)Ctx->EthreadUcAddr);
            HandleManager::RemoveMap((uintptr_t)Ctx->ThreadId);
            HandleManager::UnregisterOwnedHostHandle(SavedHostThread);
            CloseHandle(SavedHostThread);
        }
        return;
    }
    if (Ctx->EthreadUcAddr) {
        KeRundownThreadApcs(Ctx->EthreadUcAddr);
    }

    HANDLE SavedHostThread = Ctx->HostThread;
    uc_engine* SavedEngine = Ctx->Engine;
    {
        std::lock_guard<std::mutex> Lock(ThreadLock);
        Ctx->Running = false;
        Ctx->Finished.store(true, std::memory_order_release);
        Ctx->Engine = nullptr;
        Ctx->HostThread = nullptr;
        ThreadByIdMap.erase(Ctx->ThreadId);
        gSnapshotThreads.erase(
            std::remove(gSnapshotThreads.begin(), gSnapshotThreads.end(), Ctx),
            gSnapshotThreads.end());
        for (auto It = ThreadMap.begin(); It != ThreadMap.end(); ++It) {
            if (It->second == Ctx) {
                ThreadMap.erase(It);
                break;
            }
        }
    }
    {
        std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
        if (SavedHostThread) Environment::ThreadManager::environment_threads.erase((uintptr_t)SavedHostThread);
        Environment::ThreadManager::environment_threads.erase((uintptr_t)Ctx->ThreadId);
    }

    if (SavedHostThread) {
        if (Ctx->EthreadUcAddr) HandleManager::RemoveMap((uintptr_t)Ctx->EthreadUcAddr);
        HandleManager::RemoveMap((uintptr_t)Ctx->ThreadId);
        HandleManager::UnregisterOwnedHostHandle(SavedHostThread);
        CloseHandle(SavedHostThread);
    }
    if (SavedEngine) {
        GdbStub::DetachEngine(SavedEngine);
        UnicornEmu::ClearEngineIrql(SavedEngine);
        UnicornEmu::ClearEngineMsrs(SavedEngine);
        GuestPageTables::InvalidateEngineSelfRefMappings(SavedEngine, false);
        ProcessVmManager::DetachEngine(SavedEngine);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_close(SavedEngine);
    }
    if (Ctx->StackBase || Ctx->KpcrUcAddr) {
        std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
        UnicornEmu::MappedRegions.erase(
            std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                [&](const MemoryRegion& R) {
                    return (Ctx->StackBase && R.UcBase == Ctx->StackBase) ||
                           (Ctx->KpcrUcAddr && R.UcBase == Ctx->KpcrUcAddr);
                }),
            UnicornEmu::MappedRegions.end());
        UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    if (Ctx->StackBase) {
        UnicornMem::Untrack(Ctx->StackBase);
        if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            uc_mem_unmap(UnicornEmu::PrimaryEngine, Ctx->StackBase, Ctx->StackSize);
        }
    }
    if (Ctx->KpcrUcAddr) {
        UnicornMem::Untrack(Ctx->KpcrUcAddr);
        if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            uc_mem_unmap(UnicornEmu::PrimaryEngine, Ctx->KpcrUcAddr, 0x10000);
        }
    }
    if (Ctx->StackHostPtr) {
        UnicornMem::QuarantineHostBuffer(nullptr, Ctx->StackHostPtr, Ctx->StackSize);
        Ctx->StackHostPtr = nullptr;
    }
    if (Ctx->KpcrHostPtr) {
        UnicornMem::QuarantineHostBuffer(nullptr, Ctx->KpcrHostPtr, 0x10000);
        Ctx->KpcrHostPtr = nullptr;
    }
    if (Ctx->EthreadUcAddr) {
        UnicornEmu::UnregisterKstructWatch(Ctx->EthreadUcAddr);
    }
    if (Ctx->EthreadUcAddr && UnicornMem::IsTracked(Ctx->EthreadUcAddr)) {
        UnicornMem::FreePool(nullptr, Ctx->EthreadUcAddr);
    }
    UnicornMem::DrainQuarantine();

    Logger::Log("{MAG}Terminated thread %llu with status 0x%lx{RESET}\n", Ctx->ThreadId, ExitStatus);

    delete Ctx;
}

ThreadContext* UnicornThread::GetCurrent() {
    // Every writer to ThreadMap (ThreadEntryCore and KeIpiGenericCall peer threads)
    // sets TlsContext for its own OS thread, so the primary thread returns nullptr lock-free.
    return TlsContext;
}

ThreadContext* UnicornThread::SetCurrentTlsContext(ThreadContext* NewCtx) {
    ThreadContext* Prev = TlsContext;
    TlsContext = NewCtx;
    return Prev;
}

bool UnicornThread::IsCurrentForceAborted() {
    auto* Ctx = GetCurrent();
    return Ctx && Ctx->ForceAbort.load(std::memory_order_acquire);
}

ThreadContext* UnicornThread::FindByThreadId(uint64_t ThreadId) {
    std::lock_guard<std::mutex> Lock(ThreadLock);
    auto It = ThreadByIdMap.find(ThreadId);
    return (It != ThreadByIdMap.end()) ? It->second : nullptr;
}

_ETHREAD* UnicornThread::GetCurrentEthread() {
    auto Ctx = GetCurrent();
    if (Ctx && Ctx->EthreadHostPtr)
        return Ctx->EthreadHostPtr;
    if (auto* MappedPrimary = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC))
        return MappedPrimary;
    return &FakeKernelThread;
}

uint64_t UnicornThread::GetCurrentEthreadUc() {
    auto Ctx = GetCurrent();
    return (Ctx && Ctx->EthreadUcAddr) ? Ctx->EthreadUcAddr : ETHREAD_BASE_UC;
}

uc_engine* UnicornThread::GetCurrentEngine() {
    if (TlsEngineOverride)
        return TlsEngineOverride;
    auto Ctx = GetCurrent();
    return Ctx ? Ctx->Engine : UnicornEmu::PrimaryEngine;
}

uc_engine* UnicornThread::SetTempEngineOverride(uc_engine* NewEngine) {
    uc_engine* Prev = TlsEngineOverride;
    TlsEngineOverride = NewEngine;
    return Prev;
}

void UnicornThread::ExportSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Lock(ThreadLock);
    char Buf[256] = {};
    for (const auto& [Tid, Ctx] : ThreadByIdMap) {
        if (!Ctx) continue;
        snprintf(Buf, sizeof(Buf), "snap_thread\t0x%llx\t0x%llx\t0x%llx\t0x%llx\t0x%llx\n",
            (unsigned long long)Tid,
            (unsigned long long)Ctx->EthreadUcAddr,
            (unsigned long long)Ctx->OwnerPid,
            (unsigned long long)Ctx->StartRoutine,
            (unsigned long long)Ctx->StartContext);
        Out << Buf;
    }
}

void UnicornThread::ResetSnapshotThreads() {
    std::vector<ThreadContext*> ToDelete;
    {
        std::lock_guard<std::mutex> Lock(ThreadLock);
        ToDelete.swap(gSnapshotThreads);
        for (ThreadContext* Ctx : ToDelete) {
            if (!Ctx) continue;
            auto It = ThreadByIdMap.find(Ctx->ThreadId);
            if (It != ThreadByIdMap.end() && It->second == Ctx) {
                ThreadByIdMap.erase(It);
            }
        }
    }
    for (ThreadContext* Ctx : ToDelete) {
        if (!Ctx) continue;
        if (Ctx->EthreadUcAddr) HandleManager::RemoveMap((uintptr_t)Ctx->EthreadUcAddr);
        HandleManager::RemoveMap((uintptr_t)Ctx->ThreadId);
        {
            std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
            if (Ctx->HostThread) Environment::ThreadManager::environment_threads.erase((uintptr_t)Ctx->HostThread);
            Environment::ThreadManager::environment_threads.erase((uintptr_t)Ctx->ThreadId);
        }
        if (Ctx->HostThread) {
            HandleManager::UnregisterOwnedHostHandle(Ctx->HostThread);
            CloseHandle(Ctx->HostThread);
            Ctx->HostThread = nullptr;
        }
        delete Ctx;
    }
}

void UnicornThread::ImportSnapshotRow(uint64_t ThreadId, uint64_t EthreadUc, uint64_t OwnerPid, uint64_t StartRoutine, uint64_t StartContext) {
    if (!ThreadId || !EthreadUc) return;
    HANDLE Ev = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    if (!Ev) return;
    HandleManager::RegisterOwnedHostHandle(Ev);

    auto* Ctx = new ThreadContext();
    Ctx->ThreadId = ThreadId;
    Ctx->EthreadUcAddr = EthreadUc;
    Ctx->EthreadHostPtr = (_ETHREAD*)UnicornMem::UcToHost(EthreadUc);
    Ctx->OwnerPid = OwnerPid ? OwnerPid : 4ULL;
    Ctx->StartRoutine = StartRoutine;
    Ctx->StartContext = StartContext;
    Ctx->HostThread = Ev;
    Ctx->Running = false;
    Ctx->Terminated.store(true, std::memory_order_release);
    Ctx->Finished.store(true, std::memory_order_release);

    if (Ctx->EthreadHostPtr) {
        Ctx->EthreadHostPtr->Tcb.Header.SignalState = 1;
    }

    HandleManager::SetMap((uintptr_t)EthreadUc, (uintptr_t)Ev);
    HandleManager::SetMap((uintptr_t)ThreadId, (uintptr_t)Ev);
    if (Ctx->EthreadHostPtr) {
        std::lock_guard<std::mutex> TmGuard(Environment::ThreadManager::ThreadManagerLock);
        Environment::ThreadManager::environment_threads[(uintptr_t)Ev] = Ctx->EthreadHostPtr;
        Environment::ThreadManager::environment_threads[(uintptr_t)ThreadId] = Ctx->EthreadHostPtr;
    }

    std::lock_guard<std::mutex> Lock(ThreadLock);
    ThreadByIdMap[ThreadId] = Ctx;
    gSnapshotThreads.push_back(Ctx);
    if (ThreadId >= NextThreadId) {
        NextThreadId = ThreadId + 1ULL;
    }
}

uint32_t UnicornThread::TickWorkers(uint64_t FilterTid, uint64_t ExplicitStartVa, uint64_t ExplicitCtx, uint32_t TimeoutMs, uint32_t& OutCompleted) {
    OutCompleted = 0;
    const DWORD EffTimeout = TimeoutMs ? (DWORD)TimeoutMs : 1500u;
    struct WorkerSpec { uint64_t Tid; uint64_t StartVa; uint64_t StartCtx; };
    std::vector<WorkerSpec> Specs;
    if (ExplicitStartVa != 0) {
        Specs.push_back({ FilterTid, ExplicitStartVa, ExplicitCtx });
    } else {
        std::lock_guard<std::mutex> Lock(ThreadLock);
        for (const auto& [Tid, Ctx] : ThreadByIdMap) {
            if (!Ctx || Ctx->StartRoutine == 0) continue;
            if (FilterTid != 0 && Tid != FilterTid) continue;
            Specs.push_back({ Tid, Ctx->StartRoutine, Ctx->StartContext });
        }
        std::sort(Specs.begin(), Specs.end(), [](const WorkerSpec& A, const WorkerSpec& B) {
            return A.Tid < B.Tid;
        });
    }

    uint32_t Launched = 0;
    const bool PrevStop = KevlarGlobal::StopRequested;
    KevlarGlobal::StopRequested = false;
    for (const auto& Spec : Specs) {
        Logger::Log("{MAG}[WORKER] tick start=0x%llx ctx=0x%llx src_tid=%llu timeout_ms=%u{RESET}\n",
            (unsigned long long)Spec.StartVa, (unsigned long long)Spec.StartCtx,
            (unsigned long long)Spec.Tid, (unsigned)EffTimeout);
        ThreadContext* RunCtx = CreateEx(Spec.StartVa, Spec.StartCtx, 0, 0, 0, nullptr);
        if (!RunCtx) continue;
        Launched++;
        DWORD WaitRes = WAIT_TIMEOUT;
        if (RunCtx->HostThread) {
            WaitRes = WaitForSingleObject(RunCtx->HostThread, EffTimeout);
        }
        if (WaitRes == WAIT_OBJECT_0 || RunCtx->Finished.load(std::memory_order_acquire)) {
            OutCompleted++;
        } else {
            RunCtx->ForceAbort.store(true, std::memory_order_release);
            RunCtx->Terminated.store(true, std::memory_order_release);
            uc_engine* Eng = nullptr;
            {
                std::lock_guard<std::mutex> Lock(ThreadLock);
                Eng = RunCtx->Engine;
            }
            if (Eng) {
                uc_emu_stop(Eng);
            }
            if (RunCtx->HostThread) {
                WaitForSingleObject(RunCtx->HostThread, 2000u);
            }
        }
        Terminate(RunCtx, 0);
    }
    KevlarGlobal::StopRequested = PrevStop;
    return Launched;
}
