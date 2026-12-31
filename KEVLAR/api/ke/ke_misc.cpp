#include "include/common.h"
#include "ke_misc.h"
#include "ke_timer.h"
#include "api/nt/nt_memory.h"
#include "api/ex/ex_misc.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/guest_page_tables.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include "core/debug/gdb_stub.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <ostream>
#include <thread>
#include <malloc.h>

static uc_err RunIpiCallbackLoop(uc_engine* Engine, uint64_t EntryRip) {
    uint64_t CurRip = EntryRip;
    UnicornEmu::GetPendingSehResume() = {};
    for (;;) {
        uc_err Err = uc_emu_start(Engine, CurRip, SENTINEL_RET_ADDR, 0, 0);
        if (KevlarGlobal::StopRequested)
            return Err;

        if (UnicornEmu::ConsumePendingSehResume(Engine, CurRip)) {
            continue;
        }

        if (Err == UC_ERR_INSN_INVALID) {
            uint64_t CurrentRip = 0;
            uc_reg_read(Engine, UC_X86_REG_RIP, &CurrentRip);
            InsnEmulator::GetPendingInsnFault() = {};
            if (InsnEmulator::TryEmulate(Engine, CurrentRip)) {
                uc_reg_read(Engine, UC_X86_REG_RIP, &CurRip);
                continue;
            }
            auto& InsnFault = InsnEmulator::GetPendingInsnFault();
            if (InsnFault.Active) {
                uint32_t Code = InsnFault.ExceptionCode;
                uint64_t FaultAddr = InsnFault.FaultAddress;
                uint64_t AccType = InsnFault.AccessType;
                InsnFault = {};
                if (SehDispatch::DispatchException(Engine, Code, FaultAddr, AccType)) {
                    uc_reg_read(Engine, UC_X86_REG_RIP, &CurRip);
                    continue;
                }
                return Err;
            }
            if (SehDispatch::DispatchException(Engine, STATUS_ILLEGAL_INSTRUCTION_EX, 0)) {
                uc_reg_read(Engine, UC_X86_REG_RIP, &CurRip);
                continue;
            }
        }

        return Err;
    }
}

_ETHREAD* h_KeGetCurrentThread() { return (_ETHREAD*)UnicornThread::GetCurrentEthreadUc(); }

uint64_t h_KeAreAllApcsDisabled() {
    uint64_t Irql = h_KeGetCurrentIrql();
    auto* Eth = UnicornThread::GetCurrentEthread();
    return ((Eth && Eth->Tcb.SpecialApcDisable != 0) || Irql >= 1) ? 1ULL : 0ULL;
}

uint64_t h_KeAreApcsDisabled() {
    uint64_t Irql = h_KeGetCurrentIrql();
    auto* Eth = UnicornThread::GetCurrentEthread();
    return ((Eth && Eth->Tcb.CombinedApcDisable != 0) || Irql >= 1) ? 1ULL : 0ULL;
}

ULONG h_KeQueryTimeIncrement() {
    return 156250; //machine with no hv
}

NTSTATUS h_KeDelayExecutionThread(char WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval) {
    const uint8_t Mode = ((uint8_t)WaitMode & 1u);
    KeScopedThreadWait ScopedWait(Mode, Alertable);
    NTSTATUS BreakStatus = STATUS_SUCCESS;
    if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
        return BreakStatus;

    if (!Interval) return STATUS_SUCCESS;
    auto HostInterval = UcPtr(Interval);
    if (!HostInterval) return STATUS_INVALID_PARAMETER;

    LONGLONG Val = HostInterval->QuadPart;
    int64_t Delay100Ns = 0;
    if (Val < 0) {
        Delay100Ns = (Val == LLONG_MIN) ? 600000000LL : (-Val);
    } else if (Val > 0) {
        int64_t NowSys = GetVirtualSystemTime100Ns();
        Delay100Ns = (Val > NowSys) ? (Val - NowSys) : 0;
    }

    if (Delay100Ns <= 0) {
        Sleep(0);
        if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
            return BreakStatus;
        return STATUS_SUCCESS;
    }

    // Cap real host wall-clock sleep while still advancing virtual clock by the requested interval
    int64_t CappedVirtual100Ns = (Delay100Ns > 600000000LL) ? 600000000LL : Delay100Ns;
    uint64_t HostSleepMs64 = (uint64_t)(CappedVirtual100Ns / 10000LL);
    if (HostSleepMs64 == 0 && CappedVirtual100Ns > 0) {
        HostSleepMs64 = 1ULL;
    }
    if (HostSleepMs64 > 250ULL && KevlarGlobal::BatchMode) {
        HostSleepMs64 = Alertable ? 150ULL : 50ULL;
    } else if (HostSleepMs64 > 2000ULL) {
        HostSleepMs64 = 2000ULL;
    }

    HANDLE ApcWakeEv = KeGetCurrentThreadApcWakeEvent();
    auto* CurCtx = UnicornThread::GetCurrent();
    const DWORD TotalHostMs = (DWORD)HostSleepMs64;
    DWORD RemMs = TotalHostMs;
    int64_t RemainingVirt100Ns = CappedVirtual100Ns;
    while (RemMs > 0) {
        if (KevlarGlobal::StopRequested || (CurCtx && CurCtx->Terminated.load(std::memory_order_acquire))) {
            if (auto* CurUc = UnicornThread::GetCurrentEngine()) uc_emu_stop(CurUc);
            return STATUS_SUCCESS;
        }
        if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
            return BreakStatus;
        if (GdbStub::IsPaused()) {
            Sleep(10);
            continue;
        }
        DWORD Step = (RemMs > 25) ? 25 : RemMs;
        const bool WasPaused = GdbStub::IsPaused();
        const int64_t PrePause = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER PreQpc, PostQpc;
        QueryPerformanceCounter(&PreQpc);
        DWORD WaitRes = ApcWakeEv ? WaitForSingleObject(ApcWakeEv, Step) : WAIT_TIMEOUT;
        if (!ApcWakeEv) Sleep(Step);
        QueryPerformanceCounter(&PostQpc);
        const int64_t PostPause = GetTotalHostPauseQpcTicks();

        if (WaitRes == WAIT_OBJECT_0) {
            if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause && UnicornEmu::QpcFrequency > 0 && PostQpc.QuadPart > PreQpc.QuadPart) {
                DWORD ElapsedMs = (DWORD)(((PostQpc.QuadPart - PreQpc.QuadPart) * 1000LL) / UnicornEmu::QpcFrequency);
                if (ElapsedMs > Step) ElapsedMs = Step;
                if (ElapsedMs > 0) {
                    RemMs -= ElapsedMs;
                    int64_t VirtAdv = (TotalHostMs > 0) ? (CappedVirtual100Ns * (int64_t)ElapsedMs) / (int64_t)TotalHostMs : 0;
                    if (VirtAdv > RemainingVirt100Ns) VirtAdv = RemainingVirt100Ns;
                    if (VirtAdv > 0) {
                        AdvanceVirtualSleep100Ns(VirtAdv);
                        RemainingVirt100Ns -= VirtAdv;
                    }
                }
            }
            if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
                return BreakStatus;
            continue;
        }

        if (!WasPaused && !GdbStub::IsPaused() && PostPause == PrePause) {
            RemMs -= Step;
            int64_t VirtStep = (RemMs == 0)
                ? RemainingVirt100Ns
                : (TotalHostMs > 0 ? (CappedVirtual100Ns * (int64_t)Step) / (int64_t)TotalHostMs : RemainingVirt100Ns);
            if (VirtStep > RemainingVirt100Ns) VirtStep = RemainingVirt100Ns;
            if (VirtStep > 0) {
                AdvanceVirtualSleep100Ns(VirtStep);
                RemainingVirt100Ns -= VirtStep;
            }
        }
    }

    if (RemainingVirt100Ns > 0) {
        AdvanceVirtualSleep100Ns(RemainingVirt100Ns);
    }
    KeDrainDueTimersOnClockAdvance();
    if (KeServiceWaitApcsAndAlerts(Mode, Alertable, BreakStatus))
        return BreakStatus;
    return STATUS_SUCCESS;
}

ULONG_PTR h_KeIpiGenericCall(PVOID BroadcastFunction, ULONG_PTR Context) {
    uint64_t FuncAddr = (uint64_t)BroadcastFunction;
    Logger::Log("{CYN}\tKeIpiGenericCall: func=%llx ctx=%llx -> executing callback{RESET}\n", FuncAddr, Context);

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) {
        auto ThrCtx = UnicornThread::GetCurrent();
        Uc = ThrCtx ? ThrCtx->Engine : UnicornEmu::PrimaryEngine;
    }
    if (!Uc || !FuncAddr) {
        Logger::Log("{RED}\tKeIpiGenericCall: no engine or null callback, returning 0{RESET}\n");
        return 0;
    }

    static std::mutex IpiBroadcastMtx;
    std::lock_guard<std::mutex> IpiBroadcastLock(IpiBroadcastMtx);

    uint64_t SaveRcx = 0, SaveRdx = 0, SaveR8 = 0, SaveR9 = 0, SaveR10 = 0, SaveR11 = 0;
    uint64_t SaveRsp = 0, SaveRax = 0, SaveRbx = 0, SaveRdi = 0, SaveRsi = 0, SaveRbp = 0;
    uint64_t SaveR12 = 0, SaveR13 = 0, SaveR14 = 0, SaveR15 = 0;
    uc_reg_read(Uc, UC_X86_REG_RCX, &SaveRcx);
    uc_reg_read(Uc, UC_X86_REG_RDX, &SaveRdx);
    uc_reg_read(Uc, UC_X86_REG_R8, &SaveR8);
    uc_reg_read(Uc, UC_X86_REG_R9, &SaveR9);
    uc_reg_read(Uc, UC_X86_REG_R10, &SaveR10);
    uc_reg_read(Uc, UC_X86_REG_R11, &SaveR11);
    uc_reg_read(Uc, UC_X86_REG_R12, &SaveR12);
    uc_reg_read(Uc, UC_X86_REG_R13, &SaveR13);
    uc_reg_read(Uc, UC_X86_REG_R14, &SaveR14);
    uc_reg_read(Uc, UC_X86_REG_R15, &SaveR15);
    uc_reg_read(Uc, UC_X86_REG_RSP, &SaveRsp);
    uc_reg_read(Uc, UC_X86_REG_RAX, &SaveRax);
    uc_reg_read(Uc, UC_X86_REG_RBX, &SaveRbx);
    uc_reg_read(Uc, UC_X86_REG_RDI, &SaveRdi);
    uc_reg_read(Uc, UC_X86_REG_RSI, &SaveRsi);
    uc_reg_read(Uc, UC_X86_REG_RBP, &SaveRbp);

    uint64_t Rcx = Context;
    uc_reg_write(Uc, UC_X86_REG_RCX, &Rcx);

    uint64_t PreDr0 = 0, PreDr7 = 0;
    uc_reg_read(Uc, UC_X86_REG_DR0, &PreDr0);
    uc_reg_read(Uc, UC_X86_REG_DR7, &PreDr7);
    Logger::Log("{CYN}\tKeIpiGenericCall pre: SaveRax=0x%llx DR0=0x%llx DR7=0x%llx{RESET}\n",
        SaveRax, PreDr0, PreDr7);

    uint8_t SavedCallerIrql = UnicornEmu::GetEngineIrql(Uc);
    uint64_t SavedCallerGsBase = KPCR_BASE_UC;
    uc_reg_read(Uc, UC_X86_REG_GS_BASE, &SavedCallerGsBase);
    uint32_t SavedCallerCpuNum = 0;
    if (auto* HostCpuPtr = (uint32_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x1A4ULL)) {
        SavedCallerCpuNum = *HostCpuPtr;
        *HostCpuPtr = 0; // CPU 0 runs on the initiating engine; peers run on CPUs 1..N-1
    }
    if (auto* HostObsPtr = (uint8_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x52ULL)) *HostObsPtr = 0;
    if (auto* HostLegPtr = (uint8_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x184ULL)) *HostLegPtr = 0;
    UnicornEmu::SetEngineIrql(Uc, 14 /* IPI_LEVEL */);

    uint64_t ScratchBase = 0;
    uint64_t BaseRsp = 0;
    if (SaveRsp < 0x10000ULL) {
        ScratchBase = UnicornMem::AllocateVariable(Uc, 0x4000, "IpiScratchStack");
        BaseRsp = (ScratchBase + 0x3F00ULL) & ~0xFULL;
    } else {
        BaseRsp = (SaveRsp - 0x100ULL) & ~0xFULL;
    }
    uint64_t Rsp = BaseRsp - 0x28;
    uint64_t Zero = 0;
    uc_mem_write(Uc, Rsp + 0x08, &Zero, 8);
    uc_mem_write(Uc, Rsp + 0x10, &Zero, 8);
    uc_mem_write(Uc, Rsp + 0x18, &Zero, 8);
    uc_mem_write(Uc, Rsp + 0x20, &Zero, 8);
    uint64_t RetAddr = SENTINEL_RET_ADDR;
    uc_mem_write(Uc, Rsp, &RetAddr, 8);
    uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);

    uint32_t TotalCpus = (uint32_t)h_KeQueryActiveProcessorCountEx(0xFFFF);
    if (TotalCpus == 0) TotalCpus = 1;
    if (TotalCpus > 16) TotalCpus = 16;
    const uint32_t PeerCount = (TotalCpus > 1) ? (TotalCpus - 1) : 0;

    std::atomic<uint32_t> PeersReady{ 0 };
    std::atomic<uint32_t> PeersRemaining{ PeerCount };
    std::atomic<bool> StartGate{ false };
    std::mutex PeerMtx;
    std::mutex PeerCreateMtx;
    std::vector<uc_engine*> ActivePeers(PeerCount, nullptr);
    std::vector<std::thread> Peers;
    Peers.reserve(PeerCount);

    for (uint32_t PeerOrd = 0; PeerOrd < PeerCount; PeerOrd++) {
        Peers.emplace_back([&, PeerOrd]() {
            const uint32_t CpuNum = PeerOrd + 1;
            uc_engine* PeerUc = nullptr;
            void* PeerStackHost = nullptr;
            uint8_t* PeerKpcrHost = nullptr;
            uint64_t PeerStackBase = 0;
            uint64_t PeerKpcrBase = 0;
            uint64_t PeerTidVal = 0;

            {
                std::lock_guard<std::mutex> CreateLock(PeerCreateMtx);
                if (!KevlarGlobal::StopRequested) {
                    PeerStackHost = _aligned_malloc(0x20000, 0x1000);
                    PeerKpcrHost = (uint8_t*)_aligned_malloc(0x10000, 0x1000);
                    if (PeerStackHost && PeerKpcrHost) {
                        memset(PeerStackHost, 0, 0x20000);
                        memset(PeerKpcrHost, 0, 0x10000);
                        memcpy(PeerKpcrHost, &FakeKPCR, sizeof(_KPCR));
                        size_t KprcbCopySize = (std::min)(sizeof(_KPRCB), (size_t)(0x10000 - 0x180));
                        memcpy(PeerKpcrHost + 0x180, &FakeCPU, KprcbCopySize);

                        {
                            std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
                            PeerTidVal = UnicornThread::NextThreadId++;
                            PeerStackBase = UnicornThread::NextStackAddr;
                            UnicornThread::NextStackAddr += 0x21000ULL;
                            PeerKpcrBase = UnicornThread::NextEthreadAddr;
                            UnicornThread::NextEthreadAddr += 0x10000ULL;
                        }

                        const uint64_t PeerStackTop = PeerStackBase + 0x20000ULL;
                        *(uint64_t*)(PeerKpcrHost + 0x00) = GDT_BASE_UC;
                        *(uint64_t*)(PeerKpcrHost + 0x08) = PeerStackTop;
                        *(uint64_t*)(PeerKpcrHost + 0x10) = PeerStackBase;
                        *(uint64_t*)(PeerKpcrHost + 0x18) = PeerKpcrBase;
                        *(uint64_t*)(PeerKpcrHost + 0x20) = PeerKpcrBase + 0x180ULL;
                        *(uint64_t*)(PeerKpcrHost + 0x38) = IDT_BASE_UC;
                        PeerKpcrHost[0x50] = 14; // IPI_LEVEL
                        PeerKpcrHost[0x52] = (uint8_t)CpuNum;
                        PeerKpcrHost[0x184] = (uint8_t)CpuNum;
                        *(uint64_t*)(PeerKpcrHost + 0x188) = ETHREAD_BASE_UC;
                        *(uint64_t*)(PeerKpcrHost + 0x198) = ETHREAD_BASE_UC;
                        *(uint32_t*)(PeerKpcrHost + 0x1A4) = CpuNum;
                        *(uint64_t*)(PeerKpcrHost + 0x1A8) = PeerStackTop;
                        *(uint64_t*)(PeerKpcrHost + 0x248) = (1ULL << (CpuNum & 63u));
                        PeerKpcrHost[0x251] = (uint8_t)CpuNum;
                        *(uint32_t*)(PeerKpcrHost + 0x254) = CpuNum;

                        UnicornMem::TrackExisting(PeerStackBase, PeerStackHost, 0x20000, "IpiPeerStack");
                        UnicornMem::TrackExisting(PeerKpcrBase, PeerKpcrHost, 0x10000, "IpiPeerKPCR");
                        {
                            std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
                            UnicornEmu::MappedRegions.push_back({ PeerStackBase, 0x20000, PeerStackHost, "IpiPeerStack", UC_PROT_ALL });
                            UnicornEmu::MappedRegions.push_back({ PeerKpcrBase, 0x10000, PeerKpcrHost, "IpiPeerKPCR", UC_PROT_ALL });
                        }

                        PeerUc = UnicornEmu::CreateEngine();
                        if (PeerUc) {
                            uc_reg_write(PeerUc, UC_X86_REG_GS_BASE, &PeerKpcrBase);
                            UnicornEmu::SetEngineIrql(PeerUc, 14 /* IPI_LEVEL */);
                            UnicornEmu::SetEngineMsrValue(PeerUc, 0xC0000103u, (uint64_t)CpuNum);
                            UnicornEmu::SetEngineMsrValue(PeerUc, 0x1Bu, 0xFEE00C00ULL);

                            uint64_t PeerRsp = (PeerStackTop - 0x100ULL) - 8ULL;
                            uint64_t PeerRet = SENTINEL_RET_ADDR;
                            uc_mem_write(PeerUc, PeerRsp, &PeerRet, 8);
                            uint64_t PeerRflags = 0x286;
                            uc_reg_write(PeerUc, UC_X86_REG_RCX, &Context);
                            uc_reg_write(PeerUc, UC_X86_REG_RSP, &PeerRsp);
                            uc_reg_write(PeerUc, UC_X86_REG_RFLAGS, &PeerRflags);
                        } else {
                            {
                                std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
                                UnicornEmu::MappedRegions.erase(
                                    std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                                        [&](const MemoryRegion& R) {
                                            return R.UcBase == PeerStackBase || R.UcBase == PeerKpcrBase;
                                        }),
                                    UnicornEmu::MappedRegions.end());
                            }
                            UnicornMem::Untrack(PeerStackBase);
                            UnicornMem::Untrack(PeerKpcrBase);
                            _aligned_free(PeerKpcrHost);
                            _aligned_free(PeerStackHost);
                            PeerKpcrHost = nullptr;
                            PeerStackHost = nullptr;
                        }
                    } else {
                        if (PeerStackHost) _aligned_free(PeerStackHost);
                        if (PeerKpcrHost) _aligned_free(PeerKpcrHost);
                        PeerStackHost = nullptr;
                        PeerKpcrHost = nullptr;
                    }
                }
            }

            if (!PeerUc) {
                PeersReady.fetch_add(1, std::memory_order_release);
                PeersRemaining.fetch_sub(1, std::memory_order_release);
                return;
            }

            ThreadContext LocalPeerCtx = {};
            LocalPeerCtx.Engine = PeerUc;
            LocalPeerCtx.ThreadId = PeerTidVal;
            LocalPeerCtx.StackBase = PeerStackBase;
            LocalPeerCtx.StackSize = 0x20000;
            LocalPeerCtx.KpcrUcAddr = PeerKpcrBase;
            LocalPeerCtx.KpcrHostPtr = PeerKpcrHost;
            LocalPeerCtx.EthreadUcAddr = ETHREAD_BASE_UC;
            LocalPeerCtx.EthreadHostPtr = &FakeKernelThread;
            LocalPeerCtx.Running = true;

            DWORD PeerOsTid = GetCurrentThreadId();
            UnicornThread::ScopedTlsContext TlsGuard(&LocalPeerCtx);
            UnicornThread::ScopedActiveWorker WorkerGuard;
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                UnicornThread::ThreadMap[PeerOsTid] = &LocalPeerCtx;
            }
            {
                std::lock_guard<std::mutex> G(PeerMtx);
                ActivePeers[PeerOrd] = PeerUc;
            }

            PeersReady.fetch_add(1, std::memory_order_release);
            while (!StartGate.load(std::memory_order_acquire) && !KevlarGlobal::StopRequested) {
                _mm_pause();
            }

            if (!KevlarGlobal::StopRequested) {
                uc_err PeerErr = RunIpiCallbackLoop(PeerUc, FuncAddr);
                if (PeerErr != UC_ERR_OK) {
                    uint64_t PeerRip = 0;
                    uc_reg_read(PeerUc, UC_X86_REG_RIP, &PeerRip);
                    Logger::Log("{YEL}\tKeIpiGenericCall: peer CPU %u exited err=%d (%s) at RIP=0x%llx{RESET}\n",
                        CpuNum, PeerErr, uc_strerror(PeerErr), PeerRip);
                }
            }

            {
                std::lock_guard<std::mutex> G(PeerMtx);
                ActivePeers[PeerOrd] = nullptr;
            }
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                LocalPeerCtx.Running = false;
                UnicornThread::ThreadMap.erase(PeerOsTid);
            }
            GdbStub::DetachEngine(PeerUc);
            UnicornEmu::ClearEngineIrql(PeerUc);
            UnicornEmu::ClearEngineMsrs(PeerUc);
            GuestPageTables::InvalidateEngineSelfRefMappings(PeerUc, false);
            ProcessVmManager::DetachEngine(PeerUc);
            {
                std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
                UnicornEmu::MappedRegions.erase(
                    std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                        [&](const MemoryRegion& R) {
                            return R.UcBase == PeerStackBase || R.UcBase == PeerKpcrBase;
                        }),
                    UnicornEmu::MappedRegions.end());
            }
            UnicornMem::Untrack(PeerStackBase);
            UnicornMem::Untrack(PeerKpcrBase);
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                uc_close(PeerUc);
            }
            UnicornMem::QuarantineHostBuffer(nullptr, PeerKpcrHost, 0x10000);
            UnicornMem::QuarantineHostBuffer(nullptr, PeerStackHost, 0x20000);
            PeersRemaining.fetch_sub(1, std::memory_order_release);
        });
    }

    while (PeersReady.load(std::memory_order_acquire) < PeerCount && !KevlarGlobal::StopRequested) {
        Sleep(0);
    }
    StartGate.store(true, std::memory_order_release);
    const uint64_t PreIpiPteEpoch = GuestPageTables::GetCr3OverrideEpoch();

    SehDispatch::ScopedNestedContext NestedIpiSeh;
    uc_err EmuErr = RunIpiCallbackLoop(Uc, FuncAddr);

    // Wait up to 3 seconds for peers to complete normally before force-stopping stuck peers
    for (int WaitTick = 0; WaitTick < 300 && PeersRemaining.load(std::memory_order_acquire) > 0 && !KevlarGlobal::StopRequested; ++WaitTick) {
        Sleep(10);
    }
    if (PeersRemaining.load(std::memory_order_acquire) > 0) {
        std::lock_guard<std::mutex> G(PeerMtx);
        for (auto* P : ActivePeers) {
            if (P) uc_emu_stop(P);
        }
    }
    for (auto& T : Peers) {
        if (T.joinable()) T.join();
    }
    if (GuestPageTables::GetCr3OverrideEpoch() != PreIpiPteEpoch) {
        GuestPageTables::ApplyCr3OverridesToEngine(Uc);
        GuestPageTables::RequestGlobalTlbShootdown();
    }

    uint64_t Result = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Result);

    uint64_t FinalRip = 0, PostDr0 = 0, PostDr7 = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &FinalRip);
    uc_reg_read(Uc, UC_X86_REG_DR0, &PostDr0);
    uc_reg_read(Uc, UC_X86_REG_DR7, &PostDr7);
    Logger::Log("{CYN}\tKeIpiGenericCall: emu_start returned %d (%s), RAX=0x%llx, RIP=0x%llx DR0=0x%llx DR7=0x%llx{RESET}\n",
        EmuErr, uc_strerror(EmuErr), Result, FinalRip, PostDr0, PostDr7);

    if (auto* HostCpuPtr = (uint32_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x1A4ULL)) *HostCpuPtr = SavedCallerCpuNum;
    if (auto* HostObsPtr = (uint8_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x52ULL)) *HostObsPtr = (uint8_t)SavedCallerCpuNum;
    if (auto* HostLegPtr = (uint8_t*)UnicornMem::UcToHost(SavedCallerGsBase + 0x184ULL)) *HostLegPtr = (uint8_t)SavedCallerCpuNum;
    UnicornEmu::SetEngineIrql(Uc, SavedCallerIrql);
    if (ScratchBase) {
        UnicornMem::FreePool(Uc, ScratchBase);
    }

    uc_reg_write(Uc, UC_X86_REG_RCX, &SaveRcx);
    uc_reg_write(Uc, UC_X86_REG_RDX, &SaveRdx);
    uc_reg_write(Uc, UC_X86_REG_R8, &SaveR8);
    uc_reg_write(Uc, UC_X86_REG_R9, &SaveR9);
    uc_reg_write(Uc, UC_X86_REG_R10, &SaveR10);
    uc_reg_write(Uc, UC_X86_REG_R11, &SaveR11);
    uc_reg_write(Uc, UC_X86_REG_R12, &SaveR12);
    uc_reg_write(Uc, UC_X86_REG_R13, &SaveR13);
    uc_reg_write(Uc, UC_X86_REG_R14, &SaveR14);
    uc_reg_write(Uc, UC_X86_REG_R15, &SaveR15);
    uc_reg_write(Uc, UC_X86_REG_RSP, &SaveRsp);
    uc_reg_write(Uc, UC_X86_REG_RAX, &SaveRax);
    uc_reg_write(Uc, UC_X86_REG_RBX, &SaveRbx);
    uc_reg_write(Uc, UC_X86_REG_RDI, &SaveRdi);
    uc_reg_write(Uc, UC_X86_REG_RSI, &SaveRsi);
    uc_reg_write(Uc, UC_X86_REG_RBP, &SaveRbp);

    Logger::Log("{CYN}\tKeIpiGenericCall: callback returned %llx{RESET}\n", Result);
    if ((SavedCallerIrql & 0xFu) == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
    return (ULONG_PTR)Result;
}

uint64_t h_KeGetCurrentIrql() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    return UnicornEmu::GetEngineIrql(Uc);
}

uint64_t h_KfRaiseIrql(UCHAR NewIrql) {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t OldIrql = UnicornEmu::GetEngineIrql(Uc);
    UnicornEmu::SetEngineIrql(Uc, NewIrql);
    return OldIrql;
}

uint64_t h_KeRaiseIrqlToDpcLevel() {
    return h_KfRaiseIrql(2);
}

void h_KeLowerIrql(UCHAR NewIrql) {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    UnicornEmu::SetEngineIrql(Uc, NewIrql);
    if ((NewIrql & 0xFu) == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
}

void h_KfLowerIrql(UCHAR NewIrql) {
    h_KeLowerIrql(NewIrql);
}

LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency) {
    LARGE_INTEGER Result;
    Result.QuadPart = GetVirtualQpcCounter();

    if (PerformanceFrequency) {
        if (auto HostFreq = UcPtr(PerformanceFrequency)) {
            HostFreq->QuadPart = GetVirtualQpcHz();
        }
    }
    return Result;
}

void h_KeStackAttachProcess(void* Process, void* ApcState) {
    uint64_t PrevProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t TargetProcUc = Process ? (uint64_t)Process : PrevProcUc;
    if (ApcState) {
        auto HostApcState = (_KAPC_STATE*)UcPtr(ApcState);
        if (HostApcState) {
            auto* CurEth = UnicornThread::GetCurrentEthread();
            memcpy(HostApcState, CurEth ? &CurEth->Tcb.ApcState : &FakeKernelThread.Tcb.ApcState, sizeof(_KAPC_STATE));
            HostApcState->Process = (_KPROCESS*)PrevProcUc;
        }
    }
    ProcessVmManager::SwitchAddressSpace(PrevProcUc, TargetProcUc);
    Logger::Log("{CYN}\tKeStackAttachProcess: prev=%llx target=%llx{RESET}\n", PrevProcUc, TargetProcUc);
}

void h_KeUnstackDetachProcess(void* ApcState) {
    uint64_t PrevProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t RestoreProcUc = EPROCESS_BASE_UC;
    if (ApcState) {
        auto HostApcState = (_KAPC_STATE*)UcPtr(ApcState);
        if (HostApcState && HostApcState->Process) {
            RestoreProcUc = (uint64_t)HostApcState->Process;
        }
    }
    ProcessVmManager::SwitchAddressSpace(PrevProcUc, RestoreProcUc);
    Logger::Log("{CYN}\tKeUnstackDetachProcess: prev=%llx restored=%llx{RESET}\n", PrevProcUc, RestoreProcUc);
}

uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber) {
    uint64_t Count = (GroupNumber == 0 || GroupNumber == 0xFFFFu) ? KevlarGlobal::GetVirtualProcessorCount() : 0;
    Logger::Log("{CYN}\tKeQueryActiveProcessorCountEx: group=%u returning %llu{RESET}\n", GroupNumber, Count);
    return Count;
}

void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime) {
    auto HostTime = UcPtr(CurrentTime);
    if (!HostTime) return;

    HostTime->QuadPart = GetVirtualSystemTime100Ns();
}

void h_KeQuerySystemTime(PLARGE_INTEGER CurrentTime) {
    h_KeQuerySystemTimePrecise(CurrentTime);
}

ULONGLONG h_KeQueryInterruptTime() {
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONGLONG h_KeQueryInterruptTimePrecise(PULONG64 QpcTimeStamp) {
    ULONG64 QpcNow = (ULONG64)GetVirtualQpcCounter();
    if (QpcTimeStamp) {
        if (auto* HostQpc = UcPtr(QpcTimeStamp)) {
            *HostQpc = QpcNow;
        } else if (auto* Uc = UnicornThread::GetCurrentEngine()) {
            uc_mem_write(Uc, (uint64_t)QpcTimeStamp, &QpcNow, sizeof(QpcNow));
        }
    }
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONGLONG h_KeQueryUnbiasedInterruptTime() {
    return (ULONGLONG)GetVirtualInterruptTime100Ns();
}

ULONG h_KeQueryActiveProcessorCount(PKAFFINITY ActiveProcessors) {
    uint64_t Count = h_KeQueryActiveProcessorCountEx(0);
    if (ActiveProcessors) {
        if (auto* HostMask = UcPtr(ActiveProcessors)) {
            *HostMask = (Count >= 64) ? ~0ULL : ((1ULL << Count) - 1ULL);
        }
    }
    return (ULONG)Count;
}

KAFFINITY h_KeQueryActiveProcessors() {
    uint64_t Count = h_KeQueryActiveProcessorCountEx(0);
    return (Count >= 64) ? ~0ULL : ((1ULL << Count) - 1ULL);
}

LONG h_KeSetPriorityThread(PVOID Thread, LONG Priority) {
    Logger::Log("{GRY}\tKeSetPriorityThread: thread=%p prio=%ld{RESET}\n", Thread, (long)Priority);
    return 8;
}

void h_KeStallExecutionProcessor(ULONG MicroSeconds) {
    int64_t Delta100Ns = (int64_t)MicroSeconds * 10LL;
    if (Delta100Ns > 0) {
        AdvanceVirtualSleep100Ns(Delta100Ns);
    }
}

NTSTATUS h_KeExpandKernelStackAndCalloutEx(PVOID Callout, PVOID Parameter, SIZE_T Size, BOOLEAN Wait, PVOID Context) {
    (void)Wait; (void)Context;
    if (!Callout)
        return STATUS_INVALID_PARAMETER;

    uint64_t StackSize = (Size > 0x20000ULL) ? PAGE_ALIGN_UP(Size + 0x4000ULL) : 0x20000ULL;
    if (StackSize > 0x100000ULL) StackSize = 0x100000ULL;

    Logger::Log("{CYN}\tKeExpandKernelStackAndCalloutEx: callout=%p param=%p size=0x%zx{RESET}\n",
        Callout, Parameter, Size);

    if (!UnicornEmu::InvokeGuestFunction((uint64_t)Callout, (uint64_t)Parameter, 0, 0, 0, 1, nullptr, 0xFF, 0xFFFFFFFFu, StackSize)) {
        return (NTSTATUS)0xC000009A;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_KeExpandKernelStackAndCallout(PVOID Callout, PVOID Parameter, SIZE_T Size) {
    return h_KeExpandKernelStackAndCalloutEx(Callout, Parameter, Size, TRUE, nullptr);
}

namespace {
struct ProcChangeRegEntry {
    uint64_t HandleUc = 0;
    uint64_t FnUc = 0;
    uint64_t CtxUc = 0;
    uint32_t Flags = 0;
};
std::mutex gProcChangeMu;
std::vector<ProcChangeRegEntry> gProcChangeRegs;
} // namespace

PVOID h_KeRegisterProcessorChangeCallback(PVOID CallbackFunction, PVOID CallbackContext, ULONG Flags) {
    if (!CallbackFunction)
        return nullptr;

    uc_engine* ActiveUc = UnicornThread::GetCurrentEngine();
    if (!ActiveUc) ActiveUc = UnicornEmu::PrimaryEngine;
    if (!ActiveUc)
        return nullptr;

    uint64_t HandleUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 32, 'cPeK');
    if (!HandleUc)
        return nullptr;

    // KE_PROCESSOR_CHANGE_ADD_EXISTING == 0x1: invoke callback for each active logical processor
    if (Flags & 0x1u) {
        uint32_t CpuCount = (uint32_t)h_KeQueryActiveProcessorCountEx(0);
        if (CpuCount == 0) CpuCount = 1;
        if (CpuCount > 16) CpuCount = 16;

        uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 64, 'xCeK');
        auto* ScratchHost = (uint8_t*)UnicornMem::UcToHost(ScratchUc);
        if (ScratchUc && ScratchHost) {
            bool Failed = false;
            for (uint32_t CpuIdx = 0; CpuIdx < CpuCount && !Failed; ++CpuIdx) {
                for (uint32_t State = 0; State <= 1; ++State) {
                    memset(ScratchHost, 0, 64);
                    *(uint32_t*)(ScratchHost + 0x00) = State;
                    *(uint32_t*)(ScratchHost + 0x04) = CpuIdx;
                    *(uint16_t*)(ScratchHost + 0x08) = 0;
                    ScratchHost[0x0A] = (uint8_t)CpuIdx;
                    *(int32_t*)(ScratchHost + 0x20) = 0;

                    UnicornEmu::InvokeGuestFunction(
                        (uint64_t)CallbackFunction,
                        (uint64_t)CallbackContext,
                        ScratchUc,
                        ScratchUc + 0x20ULL,
                        0,
                        3,
                        nullptr,
                        0xFF,
                        CpuIdx,
                        0x20000ULL);
                    NTSTATUS OpSt = *(const NTSTATUS*)(ScratchHost + 0x20);
                    if (OpSt < 0) {
                        Logger::Log("{YEL}\tKeRegisterProcessorChangeCallback: cpu=%u state=%u aborted with 0x%08x{RESET}\n",
                            CpuIdx, State, (uint32_t)OpSt);
                        Failed = true;
                        break;
                    }
                }
            }
            UnicornMem::FreePool(ActiveUc, ScratchUc);
            if (Failed) {
                UnicornMem::FreePool(ActiveUc, HandleUc);
                return nullptr;
            }
        }
    }

    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        gProcChangeRegs.push_back(ProcChangeRegEntry{
            HandleUc, (uint64_t)CallbackFunction, (uint64_t)CallbackContext, Flags
        });
    }

    Logger::Log("{GRN}\tKeRegisterProcessorChangeCallback: fn=%p ctx=%p flags=0x%x -> handle=0x%llx{RESET}\n",
        CallbackFunction, CallbackContext, Flags, HandleUc);
    return (PVOID)HandleUc;
}

void h_KeDeregisterProcessorChangeCallback(PVOID CallbackHandle) {
    if (!CallbackHandle)
        return;
    const uint64_t HandleUc = (uint64_t)CallbackHandle;
    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        gProcChangeRegs.erase(
            std::remove_if(gProcChangeRegs.begin(), gProcChangeRegs.end(),
                [&](const ProcChangeRegEntry& E) { return E.HandleUc == HandleUc; }),
            gProcChangeRegs.end());
    }
    if (UnicornMem::IsTracked(HandleUc)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, HandleUc);
    }
}

uint32_t KeFireProcessorAddNotification(uint32_t ProcIndex) {
    uc_engine* ActiveUc = UnicornThread::GetCurrentEngine();
    if (!ActiveUc) ActiveUc = UnicornEmu::PrimaryEngine;
    if (!ActiveUc)
        return 0;

    uint32_t TotalCpus = (uint32_t)h_KeQueryActiveProcessorCountEx(0);
    if (TotalCpus == 0) TotalCpus = 1;
    const uint32_t TargetCpu = ProcIndex % TotalCpus;

    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(ActiveUc, 64, 'aPeK');
    auto* ScratchHost = ScratchUc ? (uint8_t*)UnicornMem::UcToHost(ScratchUc) : nullptr;
    if (!ScratchUc || !ScratchHost)
        return 0;

    std::vector<ProcChangeRegEntry> CopyRegs;
    {
        std::lock_guard<std::mutex> Guard(gProcChangeMu);
        CopyRegs = gProcChangeRegs;
    }

    uint32_t Fired = 0;
    for (uint32_t State = 0; State <= 1; ++State) {
        memset(ScratchHost, 0, 64);
        *(uint32_t*)(ScratchHost + 0x00) = State;
        *(uint32_t*)(ScratchHost + 0x04) = ProcIndex;
        *(uint16_t*)(ScratchHost + 0x08) = (uint16_t)(ProcIndex / 64u);
        ScratchHost[0x0A] = (uint8_t)(ProcIndex % 64u);
        *(int32_t*)(ScratchHost + 0x20) = 0;

        for (const auto& Reg : CopyRegs) {
            UnicornEmu::InvokeGuestFunction(
                Reg.FnUc, Reg.CtxUc, ScratchUc, ScratchUc + 0x20ULL,
                0, 3, nullptr, 0 /*PASSIVE_LEVEL*/, TargetCpu, 0x20000ULL);
            Fired++;
        }
        Fired += ExFireNamedSystemCallback(
            L"\\callback\\processoradd", (PVOID)ScratchUc, (PVOID)(ScratchUc + 0x20ULL));
    }

    UnicornMem::FreePool(ActiveUc, ScratchUc);
    return Fired;
}

void KeExportProcessorChangeSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    for (const auto& E : gProcChangeRegs) {
        char Buf[160] = {};
        snprintf(Buf, sizeof(Buf), "proc_change\t0x%llx\t0x%llx\t0x%llx\t0x%x\n",
            (unsigned long long)E.HandleUc,
            (unsigned long long)E.FnUc,
            (unsigned long long)E.CtxUc,
            (unsigned)E.Flags);
        Out << Buf;
    }
}

void KeImportProcessorChangeSnapshotRow(uint64_t HandleUc, uint64_t FnUc, uint64_t CtxUc, uint32_t Flags) {
    if (!HandleUc || !FnUc)
        return;
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    gProcChangeRegs.push_back(ProcChangeRegEntry{ HandleUc, FnUc, CtxUc, Flags });
}

void KeResetProcessorChangeCallbacks() {
    std::lock_guard<std::mutex> Guard(gProcChangeMu);
    gProcChangeRegs.clear();
}

ULONG h_KeCheckProcessorAffinityEx(PVOID Affinity, ULONG Processor) {
    if (!Affinity)
        return 0;
    auto* HostAff = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Affinity);
    if (!HostAff)
        return 0;
    uint16_t Count = *(const uint16_t*)(HostAff + 0);
    uint32_t GroupIdx = Processor / 64u;
    uint32_t BitIdx = Processor % 64u;
    if (GroupIdx >= Count)
        return 0;
    uint64_t Mask = *(const uint64_t*)(HostAff + 8 + GroupIdx * 8u);
    return ((Mask >> BitIdx) & 1ULL) ? 1u : 0u;
}

NTSTATUS h_KeRaiseUserException(NTSTATUS ExceptionCode) {
    return ExceptionCode;
}

ULONG h_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER ProcNumber) {
    ULONG CpuIdx = 0;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc) {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            if (const auto* HostPrcbNum = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL)) {
                CpuIdx = (ULONG)(*HostPrcbNum);
            }
        }
    }
    uint64_t Total = h_KeQueryActiveProcessorCountEx(0xFFFF);
    if (Total > 0 && CpuIdx >= (ULONG)Total) {
        CpuIdx %= (ULONG)Total;
    }
    if (ProcNumber) {
        if (auto* HostPn = UcPtr(ProcNumber)) {
            HostPn->Group = (USHORT)(CpuIdx / 64u);
            HostPn->Number = (BYTE)(CpuIdx % 64u);
            HostPn->Reserved = 0;
        }
    }
    return CpuIdx;
}

ULONG h_KeGetCurrentProcessorNumber() {
    return h_KeGetCurrentProcessorNumberEx(nullptr);
}

ULONG h_KeGetCurrentProcessorIndex() {
    return h_KeGetCurrentProcessorNumberEx(nullptr);
}

NTSTATUS h_KeGetProcessorNumberFromIndex(ULONG ProcIndex, PPROCESSOR_NUMBER ProcNumber) {
    auto* HostPn = ProcNumber ? UcPtr(ProcNumber) : nullptr;
    if (!HostPn)
        return STATUS_INVALID_PARAMETER;
    uint64_t Total = h_KeQueryActiveProcessorCountEx(0xFFFF);
    if (ProcIndex >= Total)
        return STATUS_INVALID_PARAMETER;
    HostPn->Group = (USHORT)(ProcIndex / 64u);
    HostPn->Number = (BYTE)(ProcIndex % 64u);
    HostPn->Reserved = 0;
    return STATUS_SUCCESS;
}

ULONG h_KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER ProcNumber) {
    auto* HostPn = ProcNumber ? UcPtr(ProcNumber) : nullptr;
    if (!HostPn || HostPn->Reserved != 0)
        return 0xFFFFFFFFu;
    ULONG Idx = (ULONG)HostPn->Group * 64u + (ULONG)HostPn->Number;
    if (Idx >= (ULONG)h_KeQueryActiveProcessorCountEx(0xFFFF))
        return 0xFFFFFFFFu;
    return Idx;
}

namespace {
std::atomic<uint64_t> gNtoskrnlKdbgUc{ 0 };
std::atomic<uint32_t> gNtoskrnlKdbgSize{ 0 };
std::mutex gKdbgSynthLock;

uint64_t EnsureKdbgBlockVa(uint32_t& OutSize) {
    uint64_t Existing = gNtoskrnlKdbgUc.load(std::memory_order_acquire);
    uint32_t ExistingSz = gNtoskrnlKdbgSize.load(std::memory_order_acquire);
    if (Existing && ExistingSz >= 0x300u) {
        OutSize = ExistingSz;
        return Existing;
    }
    std::lock_guard<std::mutex> G(gKdbgSynthLock);
    Existing = gNtoskrnlKdbgUc.load(std::memory_order_relaxed);
    ExistingSz = gNtoskrnlKdbgSize.load(std::memory_order_relaxed);
    if (Existing && ExistingSz >= 0x300u) {
        OutSize = ExistingSz;
        return Existing;
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint32_t KdbgSz = 0x3A0u;
    uint64_t KdbgUc = UnicornMem::AllocatePool(Uc, KdbgSz);
    uint64_t UnloadedUc = UnicornMem::AllocatePool(Uc, 0x100u);
    if (KdbgUc) {
        if (auto* Host = static_cast<uint8_t*>(UnicornMem::UcToHost(KdbgUc))) {
            memset(Host, 0, KdbgSz);
            *(uint32_t*)(Host + 0x10) = 0x4742444Bu; // 'KDBG'
            *(uint32_t*)(Host + 0x14) = KdbgSz;
            for (const auto& Mod : UnicornEmu::MappedSysMods) {
                if (_stricmp(Mod.Name.c_str(), "ntoskrnl.exe") == 0) {
                    *(uint64_t*)(Host + 0x18) = Mod.UcBase;
                    break;
                }
            }
            *(uint64_t*)(Host + 0x48) = (uint64_t)Environment::PsLoadedModuleList;
            *(uint64_t*)(Host + 0x220) = UnloadedUc; // MmUnloadedDrivers
        }
        gNtoskrnlKdbgSize.store(KdbgSz, std::memory_order_release);
        gNtoskrnlKdbgUc.store(KdbgUc, std::memory_order_release);
    }
    OutSize = KdbgSz;
    return KdbgUc;
}
} // namespace

void KeSetNtoskrnlKdbgBlock(uint64_t UcAddr, uint32_t Size) {
    if (UcAddr && Size >= 0x300u && Size <= 0x1000u) {
        gNtoskrnlKdbgSize.store(Size, std::memory_order_release);
        gNtoskrnlKdbgUc.store(UcAddr, std::memory_order_release);
    }
}

NTSTATUS h_KdCopyDataBlock(PVOID OutBuffer) {
    if (!OutBuffer) {
        return STATUS_INVALID_PARAMETER;
    }
    uint32_t KdbgSz = 0;
    uint64_t KdbgUc = EnsureKdbgBlockVa(KdbgSz);
    if (!KdbgUc || KdbgSz == 0) {
        return STATUS_UNSUCCESSFUL;
    }
    auto* SrcHost = static_cast<const uint8_t*>(UnicornMem::UcToHost(KdbgUc));
    if (!SrcHost) {
        return STATUS_UNSUCCESSFUL;
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutBuffer, SrcHost, KdbgSz)) {
        return STATUS_INVALID_PARAMETER;
    }
    Logger::Log("{CYN}\tKdCopyDataBlock: dst=0x%llx src=0x%llx size=0x%x -> 0{RESET}\n",
        (uint64_t)OutBuffer, KdbgUc, KdbgSz);
    return STATUS_SUCCESS;
}

NTSTATUS h_KeInitializeCrashDumpHeader(
    ULONG DumpType, ULONG Flags, PVOID Buffer, ULONG BufferSize, PULONG BufferNeeded)
{
    (void)DumpType;
    (void)Flags;
    constexpr ULONG kHeaderSize = 0x2000u;
    if (BufferNeeded) {
        if (auto* HostNeed = UcPtr(BufferNeeded)) {
            *HostNeed = kHeaderSize;
        }
    }
    if (!Buffer || BufferSize < 0x1000u) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    uint32_t KdbgSz = 0;
    uint64_t KdbgUc = EnsureKdbgBlockVa(KdbgSz);
    const ULONG ZeroLen = (BufferSize < kHeaderSize) ? BufferSize : kHeaderSize;
    std::vector<uint8_t> Hdr(ZeroLen, 0);
    if (Hdr.size() >= 0x88u) {
        *(uint32_t*)(Hdr.data() + 0x00) = 0x45474150u; // 'PAGE'
        *(uint32_t*)(Hdr.data() + 0x04) = 0x34365544u; // 'DU64'
        *(uint32_t*)(Hdr.data() + 0x08) = 15u;         // MajorVersion
        *(uint32_t*)(Hdr.data() + 0x0C) = 26100u;
        *(uint64_t*)(Hdr.data() + 0x20) = (uint64_t)Environment::PsLoadedModuleList;
        *(uint32_t*)(Hdr.data() + 0x30) = 0x8664u;     // MachineImageType
        *(uint32_t*)(Hdr.data() + 0x34) = (uint32_t)h_KeQueryActiveProcessorCountEx(0xFFFF);
        *(uint64_t*)(Hdr.data() + 0x80) = KdbgUc;      // KdDebuggerDataBlock
    }
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, Hdr.data(), Hdr.size())) {
        return STATUS_INVALID_PARAMETER;
    }
    Logger::Log("{CYN}\tKeInitializeCrashDumpHeader: buf=0x%llx size=0x%x kdbg=0x%llx (0x%x) -> 0{RESET}\n",
        (uint64_t)Buffer, BufferSize, KdbgUc, KdbgSz);
    return STATUS_SUCCESS;
}
