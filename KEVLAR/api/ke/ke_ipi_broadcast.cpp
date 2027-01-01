#include "include/common.h"
#include "ke_misc.h"
#include "ke_timer.h"
#include "api/nt/nt_memory.h"
#include "api/ex/ex_misc.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/unicorn_backend.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_partition.h"
#include "core/memory/dirty_page_tracker.h"
#include "core/memory/guest_page_tables.h"
#include "host/config/kevlar_telemetry.h"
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

#include "core/exec/x64_regs.h"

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


static bool RunIpiCallbackOnWhp(
    uc_engine* Engine,
    uint64_t EntryRip,
    KevlarBackend::WhpBackend& Whp,
    uc_err& OutErr)
{
    KevlarBackend::UnicornBackend UcBackend(Engine);
    KevlarBackend::GuestCpuState InitState{};
    if (!UcBackend.ExportState(InitState) || !Whp.ImportState(InitState)) {
        return false;
    }

    const auto Slice = Whp.RunSlice(EntryRip, SENTINEL_RET_ADDR, 0, 0);
    KevlarBackend::GuestCpuState OutState{};
    if (Whp.ExportState(OutState)) {
        UcBackend.ImportState(OutState);
    }

    if (Slice.Reason == KevlarBackend::RunExitReason::Completed ||
        Slice.Reason == KevlarBackend::RunExitReason::Stopped ||
        KevlarGlobal::StopRequested) {
        OutErr = UC_ERR_OK;
        return true;
    }
    if (Slice.Reason == KevlarBackend::RunExitReason::SwitchToUnicorn &&
        KevlarGlobal::WhpAllowFallbackToUnicorn) {
        const uint64_t ResumeRip = (Slice.ExitRip != 0) ? Slice.ExitRip : EntryRip;
        KevlarTelemetry::IncrementBackendSwitches();
        OutErr = RunIpiCallbackLoop(Engine, ResumeRip);
        return true;
    }
    OutErr = UC_ERR_EXCEPTION;
    return true;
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

    UnicornRegs::GprSnapshot SavedGprs{};
    UnicornRegs::ReadGprs(Uc, SavedGprs);
    const uint64_t SaveRsp = SavedGprs.Val[7];
    const uint64_t SaveRax = SavedGprs.Val[0];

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

    const bool WantWhp =
        KevlarGlobal::UseWhpBackend &&
        !GdbStub::IsActive() &&
        ProcessVmManager::GetCurrentProcessSpaceUc() == 0 &&
        GuestPageTables::GetCr3OverrideEpoch() == 0;

    std::atomic<uint32_t> PeersReady{ 0 };
    std::atomic<uint32_t> PeersRemaining{ PeerCount };
    std::atomic<bool> StartGate{ false };
    std::atomic<bool> WhpFailed{ false };
    std::atomic<bool> AllOnWhp{ false };
    std::atomic<uint32_t> UnicornTurn{ 0 };
    std::mutex PeerMtx;
    std::mutex PeerCreateMtx;
    std::vector<uc_engine*> ActivePeers(PeerCount, nullptr);
    std::vector<KevlarBackend::WhpBackend*> ActivePeerWhps(PeerCount, nullptr);
    std::vector<std::thread> Peers;
    Peers.reserve(PeerCount);

    for (uint32_t PeerOrd = 0; PeerOrd < PeerCount; PeerOrd++) {
        Peers.emplace_back([&, PeerOrd]() {
            const uint32_t CpuNum = PeerOrd + 1;
            const uint32_t MyTurn = PeerOrd + 1;
            uc_engine* PeerUc = nullptr;
            std::unique_ptr<KevlarBackend::WhpBackend> PeerWhp;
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
                        WriteLe<uint64_t>(PeerKpcrHost + 0x00, static_cast<uint64_t>(GDT_BASE_UC));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x08, static_cast<uint64_t>(PeerStackTop));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x10, static_cast<uint64_t>(PeerStackBase));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x18, static_cast<uint64_t>(PeerKpcrBase));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x20, static_cast<uint64_t>(PeerKpcrBase + 0x180ULL));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x38, static_cast<uint64_t>(IDT_BASE_UC));
                        PeerKpcrHost[0x50] = 14; // IPI_LEVEL
                        PeerKpcrHost[0x52] = (uint8_t)CpuNum;
                        PeerKpcrHost[0x184] = (uint8_t)CpuNum;
                        WriteLe<uint64_t>(PeerKpcrHost + 0x188, static_cast<uint64_t>(ETHREAD_BASE_UC));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x198, static_cast<uint64_t>(ETHREAD_BASE_UC));
                        WriteLe<uint32_t>(PeerKpcrHost + 0x1A4, static_cast<uint32_t>(CpuNum));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x1A8, static_cast<uint64_t>(PeerStackTop));
                        WriteLe<uint64_t>(PeerKpcrHost + 0x248, static_cast<uint64_t>((1ULL << (CpuNum & 63u))));
                        PeerKpcrHost[0x251] = (uint8_t)CpuNum;
                        WriteLe<uint32_t>(PeerKpcrHost + 0x254, static_cast<uint32_t>(CpuNum));

                        UnicornMem::TrackExisting(PeerStackBase, PeerStackHost, 0x20000, "IpiPeerStack");
                        UnicornMem::TrackExisting(PeerKpcrBase, PeerKpcrHost, 0x10000, "IpiPeerKPCR");
                        {
                            std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
                            UnicornEmu::MappedRegions.push_back({ PeerStackBase, 0x20000, PeerStackHost, "IpiPeerStack", UC_PROT_ALL });
                            UnicornEmu::MappedRegions.push_back({ PeerKpcrBase, 0x10000, PeerKpcrHost, "IpiPeerKPCR", UC_PROT_ALL });
                            UnicornEmu::NotifyMappedRegionsMutated();
                        }

                        PeerUc = UnicornEmu::CreateEngine(UnicornEmu::kTransientTcgBufferSize);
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

                            if (WantWhp && !WhpFailed.load(std::memory_order_acquire)) {
                                auto Candidate = std::make_unique<KevlarBackend::WhpBackend>(
                                    PeerUc, /*AllowUnicornFallback=*/true, /*PreferVp0=*/false);
                                if (Candidate->Initialize()) {
                                    PeerWhp = std::move(Candidate);
                                } else {
                                    WhpFailed.store(true, std::memory_order_release);
                                }
                            }
                        } else {
                            if (WantWhp) WhpFailed.store(true, std::memory_order_release);
                            {
                                std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
                                UnicornEmu::MappedRegions.erase(
                                    std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                                        [&](const MemoryRegion& R) {
                                            return R.UcBase == PeerStackBase || R.UcBase == PeerKpcrBase;
                                        }),
                                    UnicornEmu::MappedRegions.end());
                                UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
                                UnicornEmu::NotifyMappedRegionsMutated();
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
                while (!StartGate.load(std::memory_order_acquire) && !KevlarGlobal::StopRequested) {
                    _mm_pause();
                }
                if (!AllOnWhp.load(std::memory_order_acquire)) {
                    while (UnicornTurn.load(std::memory_order_acquire) != MyTurn && !KevlarGlobal::StopRequested) {
                        _mm_pause();
                    }
                    UnicornTurn.fetch_add(1, std::memory_order_release);
                }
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
                ActivePeerWhps[PeerOrd] = PeerWhp.get();
            }

            PeersReady.fetch_add(1, std::memory_order_release);
            while (!StartGate.load(std::memory_order_acquire) && !KevlarGlobal::StopRequested) {
                _mm_pause();
            }

            const bool RunPeerOnWhp = AllOnWhp.load(std::memory_order_acquire) && PeerWhp != nullptr;
            if (!RunPeerOnWhp && PeerWhp) {
                std::lock_guard<std::mutex> G(PeerMtx);
                ActivePeerWhps[PeerOrd] = nullptr;
                PeerWhp->Shutdown();
                PeerWhp.reset();
            }

            if (!KevlarGlobal::StopRequested) {
                uc_err PeerErr = UC_ERR_OK;
                if (RunPeerOnWhp) {
                    if (!RunIpiCallbackOnWhp(PeerUc, FuncAddr, *PeerWhp, PeerErr)) {
                        PeerErr = RunIpiCallbackLoop(PeerUc, FuncAddr);
                    }
                } else {
                    while (UnicornTurn.load(std::memory_order_acquire) != MyTurn && !KevlarGlobal::StopRequested) {
                        _mm_pause();
                    }
                    if (!KevlarGlobal::StopRequested) {
                        PeerErr = RunIpiCallbackLoop(PeerUc, FuncAddr);
                    }
                    UnicornTurn.fetch_add(1, std::memory_order_release);
                }
                if (PeerErr != UC_ERR_OK) {
                    uint64_t PeerRip = 0;
                    uc_reg_read(PeerUc, UC_X86_REG_RIP, &PeerRip);
                    Logger::Log("{YEL}\tKeIpiGenericCall: peer CPU %u exited err=%d (%s) at RIP=0x%llx{RESET}\n",
                        CpuNum, PeerErr, uc_strerror(PeerErr), PeerRip);
                }
            } else if (!RunPeerOnWhp) {
                UnicornTurn.fetch_add(1, std::memory_order_release);
            }

            {
                std::lock_guard<std::mutex> G(PeerMtx);
                ActivePeerWhps[PeerOrd] = nullptr;
                ActivePeers[PeerOrd] = nullptr;
            }
            if (PeerWhp) {
                PeerWhp->Shutdown();
                PeerWhp.reset();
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
                UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
                UnicornEmu::NotifyMappedRegionsMutated();
            }
            UnicornMem::Untrack(PeerStackBase);
            UnicornMem::Untrack(PeerKpcrBase);
            if (KevlarBackend::WhpSharedPartition::Instance().IsInitialized()) {
                KevlarBackend::WhpSharedPartition::Instance().NotifyRangeUnmap(PeerStackBase, 0x20000);
                KevlarBackend::WhpSharedPartition::Instance().NotifyRangeUnmap(PeerKpcrBase, 0x10000);
            }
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

    std::unique_ptr<KevlarBackend::WhpBackend> CallerWhp;
    bool UseWhpForBroadcast = false;
    if (WantWhp && !WhpFailed.load(std::memory_order_acquire) && !KevlarGlobal::StopRequested) {
        auto Candidate = std::make_unique<KevlarBackend::WhpBackend>(
            Uc, /*AllowUnicornFallback=*/true, /*PreferVp0=*/false);
        if (Candidate->Initialize()) {
            CallerWhp = std::move(Candidate);
            UseWhpForBroadcast = true;
        }
    }
    AllOnWhp.store(UseWhpForBroadcast, std::memory_order_release);
    if (UseWhpForBroadcast) {
        KevlarBackend::WhpSharedPartition::Instance().SyncRegions();
    } else if (CallerWhp) {
        CallerWhp->Shutdown();
        CallerWhp.reset();
    }

    StartGate.store(true, std::memory_order_release);
    const uint64_t PreIpiPteEpoch = GuestPageTables::GetCr3OverrideEpoch();

    SehDispatch::ScopedNestedContext NestedIpiSeh;
    uc_err EmuErr = UC_ERR_OK;
    if (UseWhpForBroadcast) {
        if (!RunIpiCallbackOnWhp(Uc, FuncAddr, *CallerWhp, EmuErr)) {
            EmuErr = RunIpiCallbackLoop(Uc, FuncAddr);
        }
    } else {
        EmuErr = RunIpiCallbackLoop(Uc, FuncAddr);
        // Release peer turn 1..PeerCount sequentially so QEMU TCG never races LOCK RMW across engines.
        UnicornTurn.store(1u, std::memory_order_release);
    }

    // Wait up to 3 seconds for peers to complete normally before force-stopping stuck peers
    for (int WaitTick = 0; WaitTick < 300 && PeersRemaining.load(std::memory_order_acquire) > 0 && !KevlarGlobal::StopRequested; ++WaitTick) {
        Sleep(10);
    }
    if (PeersRemaining.load(std::memory_order_acquire) > 0) {
        std::lock_guard<std::mutex> G(PeerMtx);
        for (size_t Idx = 0; Idx < ActivePeers.size(); ++Idx) {
            if (ActivePeerWhps[Idx]) ActivePeerWhps[Idx]->Stop();
            if (ActivePeers[Idx]) uc_emu_stop(ActivePeers[Idx]);
        }
    }
    for (auto& T : Peers) {
        if (T.joinable()) T.join();
    }
    if (CallerWhp) {
        CallerWhp->Shutdown();
        CallerWhp.reset();
    }
    if (UseWhpForBroadcast) {
        if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
            KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(*Tracker);
        }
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

    UnicornRegs::WriteGprs(Uc, SavedGprs);

    Logger::Log("{CYN}\tKeIpiGenericCall: callback returned %llx{RESET}\n", Result);
    if ((SavedCallerIrql & 0xFu) == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
    return (ULONG_PTR)Result;
}

