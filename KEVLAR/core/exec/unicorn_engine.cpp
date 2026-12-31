#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/sse2_fastpath.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include "core/exec/instruction_emulator.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exception/seh_dispatch.h"
#include "core/diagnostics/diag_center.h"
#include "core/coverage/edge_coverage.h"
#include "core/diagnostics/exec_trace.h"
#include "core/debug/gdb_stub.h"
#include "core/process/unicorn_threading.h"
#include "api/ke/ke_timer.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_misc.h"
#include "api/ex/ex_misc.h"
#include "api/io/io_device.h"
#include "api/io/io_storage_ioctl.h"
#include "core/io/io_manager.h"
#include "core/registry/virtual_fs.h"
#include "core/runtime/subsystem_registry.h"
#include "api/io/flt_filter.h"
#include "api/mm/mm_virtual.h"
#include "api/ob/cm_callback.h"
#include "api/ob/ob_object.h"
#include "api/ps/ps_notify.h"
#include "api/ob/ob_directory.h"
#include "host/providers/ntoskrnl_provider.h"
#include "core/debug/dbg_bugcheck.h"
#include "core/debug/dbg_print.h"
#include "host/config/config.h"
#include <intrin.h>
#include <malloc.h>

bool UnicornEmu::DiagnosticHooksEnabled = false;
bool UnicornEmu::SehDispatchEnabled = true;
bool UnicornEmu::ModuleReadLoggingEnabled = false;
bool UnicornEmu::IntelCpuSpoofEnabled = false;
bool UnicornEmu::RdmsrInsnHookSupported = false;
bool UnicornEmu::WrmsrInsnHookSupported = false;
bool UnicornEmu::MsrCodeInterceptEnabled = false;
std::atomic<uint64_t> UnicornEmu::LastObservedRip{0};
std::atomic<bool> UnicornEmu::IntelPtMsrActive{false};
std::atomic<DWORD> UnicornEmu::PrimaryEngineActiveTid{0};

namespace UnicornEmu {
    uc_engine* PrimaryEngine = nullptr;
    uint64_t NextSentinelAddr = SENTINEL_BASE_UC;
    uint64_t NextSysModAddr = SYSMOD_BASE_UC;
    uint64_t NextStubModAddr = SYSMOD_BASE_UC + 0x40000000ULL;
    std::unordered_map<uint64_t, StubEntry> SentinelMap;
    std::unordered_map<SentinelReuseKey, uint64_t, SentinelReuseKeyHash> SentinelByKey;
    std::vector<MemoryRegion> MappedRegions;
    std::vector<SysModInfo> MappedSysMods;
    std::unordered_map<uint64_t, SysModFuncEntry> SysModFuncCache;
    std::mutex SysModFuncCacheLock;
    std::shared_mutex EngineLock;
    std::shared_mutex RegionsLock;
    std::atomic<uint64_t> RegionsEraseEpoch{ 1 };
    std::mutex UcMapLock;
    uint64_t VirtualTsc = 0;
    uint64_t TscIncrement = 50;
    ZydisDecoder Decoder;
    PendingSseFault& GetPendingSseFault() {
        static thread_local PendingSseFault State = {};
        return State;
    }

    PendingSehResume& GetPendingSehResume() {
        static thread_local PendingSehResume State = {};
        return State;
    }

    std::atomic<int64_t> HookTimeAccumulated{ 0 };
    int64_t EmulationStartQpc = 0;
    int64_t EmulationStartSystemTime = 0;
    int64_t QpcFrequency = 0;
    double TscPerQpcTick = 0.0;
}

ZydisFormatter GlobalFormatter;
void* SentinelMemory = nullptr;
void* GdtMemory = nullptr;
void* IdtMemory = nullptr;
void* KpcrBlock = nullptr;
void* EthreadBlock = nullptr;
void* EprocessBlock = nullptr;
void* DrvObjBlock = nullptr;
void* RegPathBlock = nullptr;
void* KusdBlock = nullptr;
void* HyperspaceBlock = nullptr;
void* HypervisorSharedPageBlock = nullptr;
std::atomic<bool> KusdThreadRunning{false};
HANDLE KusdStopEvent = nullptr;
HANDLE KusdThread = nullptr;

std::atomic<int> KusdReadCount{0};
std::atomic<int> KusdTimingLogCount{0};
std::atomic<int> SysModReadCount{0};

HypervisorSharedPageLogEntry HypervisorSharedPageLog[256] = {};
std::atomic<int> HypervisorSharedPageLogIdx{0};
std::atomic<int> HypervisorSharedPageReadCount{0};

BootEnvLogEntry BootEnvLog[128] = {};
std::atomic<int> BootEnvLogIdx{0};
std::atomic<int> BootEnvReadCount{0};

CodeIntegrityLogEntry CodeIntegrityLog[128] = {};
std::atomic<int> CodeIntegrityLogIdx{0};
std::atomic<int> CodeIntegrityReadCount{0};

bool UnicornEmu::Initialize() {
    KevlarGlobal::StopRequested = false;
    uc_err Err = uc_open(UC_ARCH_X86, UC_MODE_64, &PrimaryEngine);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}uc_open failed: %s{RESET}\n", uc_strerror(Err));
        return false;
    }

    Err = (uc_err)uc_ctl_tlb_mode(PrimaryEngine, UC_TLB_VIRTUAL);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}uc_ctl_tlb_mode failed: %s{RESET}\n", uc_strerror(Err));
    }

    uint32_t OldTcgBufSize = 0;
    uc_ctl_get_tcg_buffer_size(PrimaryEngine, &OldTcgBufSize);
    const uint32_t MinTcgBufSize = 128u * 1024u * 1024u;
    uint32_t NewTcgBufSize = (OldTcgBufSize >= MinTcgBufSize) ? OldTcgBufSize : MinTcgBufSize;
    if (NewTcgBufSize != OldTcgBufSize) {
        Err = (uc_err)uc_ctl_set_tcg_buffer_size(PrimaryEngine, NewTcgBufSize);
        if (Err == UC_ERR_OK) {
            Logger::Log("{GRN}TCG buffer size: %u -> %u MB{RESET}\n", OldTcgBufSize / (1024*1024), NewTcgBufSize / (1024*1024));
        } else {
            Logger::Log("{YEL}TCG buffer size set failed: %s (using default %u){RESET}\n", uc_strerror(Err), OldTcgBufSize);
        }
    } else {
        Logger::Log("{GRN}TCG buffer size: keeping %u MB{RESET}\n", OldTcgBufSize / (1024*1024));
    }

    ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&GlobalFormatter, ZYDIS_FORMATTER_STYLE_INTEL);

    InsnEmulator::Initialize();

    SentinelMemory = _aligned_malloc(SENTINEL_RANGE_SIZE, 0x1000);
    if (!SentinelMemory) {
        Logger::Log("{RED}Failed to allocate sentinel memory{RESET}\n");
        return false;
    }
    memset(SentinelMemory, 0xC3, SENTINEL_RANGE_SIZE);

    uint8_t* TrampolineHost = (uint8_t*)SentinelMemory + SENTINEL_RANGE_SIZE - 0x100;
    TrampolineHost[0] = 0xFF;
    TrampolineHost[1] = 0xD0;
    TrampolineHost[2] = 0xCC;
    TrampolineHost[0x10] = 0x48; // IRETQ (48 CF): clears QEMU TCG env->old_exception = -1 after contributory faults
    TrampolineHost[0x11] = 0xCF;
    TrampolineHost[0x20] = 0xC3; // CFG_CHECK_STUB_UC (-0x0E0): ret
    TrampolineHost[0x30] = 0xFF; // CFG_DISPATCH_STUB_UC (-0x0D0): jmp rax
    TrampolineHost[0x31] = 0xE0;
    TrampolineHost[0xE0] = 0xC3; // SENTINEL_RET_ADDR (-0x020): ret

    Err = uc_mem_map_ptr(PrimaryEngine, SENTINEL_BASE_UC, SENTINEL_RANGE_SIZE, UC_PROT_ALL, SentinelMemory);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}Sentinel range mapping failed: %s{RESET}\n", uc_strerror(Err));
        return false;
    }

    {
        std::unique_lock<std::shared_mutex> RLock(RegionsLock);
        MappedRegions.push_back({ SENTINEL_BASE_UC, SENTINEL_RANGE_SIZE, SentinelMemory, "SentinelRange", UC_PROT_ALL });
    }

    SetupHooks(PrimaryEngine);
    SetupGdt(PrimaryEngine);
    SetupIdt(PrimaryEngine);
    SetupSegmentRegisters(PrimaryEngine);
    SetupControlRegisters(PrimaryEngine);
    SetupMsrs(PrimaryEngine);
    InitMsrStore();
    // Keep global MsrStore intact across worker CreateEngine() calls

    auto StackHost = (void*)_aligned_malloc((size_t)STACK_SIZE_UC, 0x1000);
    if (!StackHost) {
        Logger::Log("{RED}Stack allocation failed{RESET}\n");
        return false;
    }
    memset(StackHost, 0, (size_t)STACK_SIZE_UC);

    Err = uc_mem_map_ptr(PrimaryEngine, STACK_BASE_UC, STACK_SIZE_UC, UC_PROT_ALL, StackHost);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}Stack mapping failed: %s{RESET}\n", uc_strerror(Err));
        return false;
    }

    {
        std::unique_lock<std::shared_mutex> RLock(RegionsLock);
        MappedRegions.push_back({ STACK_BASE_UC, STACK_SIZE_UC, StackHost, "Stack", UC_PROT_ALL });
    }
    UnicornMem::TrackExistingOwned(STACK_BASE_UC, StackHost, STACK_SIZE_UC, "PrimaryStack");

    // VirtualTsc initialized in InitTimingSpoofing()

    InitTimingSpoofing();
    SehDispatch::Initialize();

    if (DiagnosticHooksEnabled) {
        DiagCenter::Instance().Initialize();
    }

    Logger::Log("{GRN}Unicorn engine initialized{RESET}\n");
    return true;
}

void UnicornEmu::Shutdown() {
    KevlarGlobal::StopRequested = true;
    KeDrainAllTimersAndDpcs(2000);
    DrainKernelWorkItems(2000);
    {
        std::vector<ThreadContext*> ActiveWorkers;
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
                (void)Tid;
                if (Ctx) ActiveWorkers.push_back(Ctx);
            }
        }
        for (ThreadContext* Ctx : ActiveWorkers) {
            UnicornThread::Terminate(Ctx, 0);
        }
    }
    DrainTransientEnginePool();
    GdbStub::DetachEngine(PrimaryEngine);
    if (PrimaryEngine) {
        uc_close(PrimaryEngine);
        PrimaryEngine = nullptr;
    }

    if (SentinelMemory) {
        _aligned_free(SentinelMemory);
        SentinelMemory = nullptr;
    }

    if (GdtMemory) {
        _aligned_free(GdtMemory);
        GdtMemory = nullptr;
    }
    if (IdtMemory) {
        _aligned_free(IdtMemory);
        IdtMemory = nullptr;
    }

    if (KpcrBlock) {
        _aligned_free(KpcrBlock);
        KpcrBlock = nullptr;
    }

    if (EthreadBlock) {
        _aligned_free(EthreadBlock);
        EthreadBlock = nullptr;
    }

    if (EprocessBlock) {
        _aligned_free(EprocessBlock);
        EprocessBlock = nullptr;
    }

    if (DrvObjBlock) {
        _aligned_free(DrvObjBlock);
        DrvObjBlock = nullptr;
    }

    if (RegPathBlock) {
        _aligned_free(RegPathBlock);
        RegPathBlock = nullptr;
    }

    if (KusdBlock) {
        KusdThreadRunning.store(false, std::memory_order_release);
        if (KusdStopEvent) SetEvent(KusdStopEvent);
        if (KusdThread) {
            WaitForSingleObject(KusdThread, 1000);
            CloseHandle(KusdThread);
            KusdThread = nullptr;
        }
        if (KusdStopEvent) {
            CloseHandle(KusdStopEvent);
            KusdStopEvent = nullptr;
        }
        _aligned_free(KusdBlock);
        KusdBlock = nullptr;
    }

    if (HyperspaceBlock) {
        _aligned_free(HyperspaceBlock);
        HyperspaceBlock = nullptr;
    }
    if (HypervisorSharedPageBlock) {
        _aligned_free(HypervisorSharedPageBlock);
        HypervisorSharedPageBlock = nullptr;
    }

    if (DiagCenter::Instance().IsEnabled()) {
        DiagCenter::Instance().Shutdown();
    }
    EdgeCoverage::Reset();
    ExecTrace::Reset();
    ResetKstructWatches();

    {
        std::unique_lock<std::shared_mutex> Guard(EngineLock);
        ClearSentinelSlots();
        SentinelMap.clear();
        SentinelByKey.clear();
        NextSentinelAddr = SENTINEL_BASE_UC;
    }
    {
        std::unique_lock<std::shared_mutex> RLock(RegionsLock);
        MappedRegions.clear();
        RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
    }
    ClearEngineIrql(nullptr);
    ClearEngineMsrs(nullptr);
    ResetPortIoState();
    Sse2Fastpath::ResetCache();
    GuestPageTables::ResetAll();
    KusdReadCount.store(0, std::memory_order_relaxed);
    KusdTimingLogCount.store(0, std::memory_order_relaxed);
    SysModReadCount.store(0, std::memory_order_relaxed);
    HypervisorSharedPageLogIdx.store(0, std::memory_order_relaxed);
    HypervisorSharedPageReadCount.store(0, std::memory_order_relaxed);
    BootEnvLogIdx.store(0, std::memory_order_relaxed);
    BootEnvReadCount.store(0, std::memory_order_relaxed);
    CodeIntegrityLogIdx.store(0, std::memory_order_relaxed);
    CodeIntegrityReadCount.store(0, std::memory_order_relaxed);
    KevlarTelemetry::Reset();
    UnicornMem::ReleaseAllOwnedBuffers();
    UnicornMem::ResetAllPageProtections();
    CleanupLoadedModules();
    PsNotifyManager::ResetAll();
    ObjectDirectoryManager::ResetAll();
    ObCallbackManager::ResetAll();
    CmCallbackManager::ResetAll();
    FltResetSnapshotState();
    ExCallbackResetSnapshotState();
    ExResetTimerSubsystem();
    ResetDebugPrintCallbacks();
    ResetBugCheckState();
    KeResetApcSubsystem();
    KeResetProcessorChangeCallbacks();
    KeResetAffinityAndBoundState();
    IoResetDeviceStackAndShutdownState();
    IoResetPnpAndDeviceInterfaces();
    IoResetCsqAndReinitState();
    IoResetCancelAndCompletionState();
    IoManager::ResetAsyncPendingState();
    IoStorage::ResetHandles();
    VirtualFs::ResetVfsHandles();
    MmResetPagableSectionState();
    ntoskrnl_provider::ResetProviderSubsystems();
    SubsystemRegistry::ResetAll();
    CloseModReadLog();

    Logger::Log("{CYN}Unicorn engine shut down{RESET}\n");
}

namespace UnicornEmu { void ClearCr8HookSitesForEngine(uc_engine* Uc); }

namespace {
std::mutex gEngineIrqlLock;
std::unordered_map<uc_engine*, uint8_t> gEngineIrqlMap;
std::atomic<uint64_t> gEngineIrqlEpoch{ 1 };
thread_local uc_engine* tCachedIrqlUc = nullptr;
thread_local uint8_t tCachedIrqlVal = 0;
thread_local uint64_t tCachedIrqlEpoch = 0;
}

uint8_t UnicornEmu::GetEngineIrql(uc_engine* Uc) {
    if (!Uc) Uc = PrimaryEngine;
    const uint64_t Ep = gEngineIrqlEpoch.load(std::memory_order_acquire);
    if (tCachedIrqlUc == Uc && tCachedIrqlEpoch == Ep) {
        return tCachedIrqlVal;
    }
    std::lock_guard<std::mutex> G(gEngineIrqlLock);
    auto It = gEngineIrqlMap.find(Uc);
    const uint8_t Val = (It != gEngineIrqlMap.end()) ? (It->second & 0xFu) : 0u;
    tCachedIrqlUc = Uc;
    tCachedIrqlVal = Val;
    tCachedIrqlEpoch = Ep;
    return Val;
}

void UnicornEmu::SetEngineIrql(uc_engine* Uc, uint8_t Irql) {
    if (!Uc) Uc = PrimaryEngine;
    const uint8_t Masked = (uint8_t)(Irql & 0xFu);
    {
        std::lock_guard<std::mutex> G(gEngineIrqlLock);
        gEngineIrqlMap[Uc] = Masked;
    }
    const uint64_t Ep = gEngineIrqlEpoch.load(std::memory_order_acquire);
    tCachedIrqlUc = Uc;
    tCachedIrqlVal = Masked;
    tCachedIrqlEpoch = Ep;
    if (Uc) {
        uint64_t Cr8 = Masked;
        uc_reg_write(Uc, UC_X86_REG_CR8, &Cr8);
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            if (auto* HostIrql = (uint8_t*)UnicornMem::UcToHost(GsBase + 0x50ULL)) {
                *HostIrql = Masked;
            }
        }
    }
}

void UnicornEmu::ClearEngineIrql(uc_engine* Uc) {
    ClearCr8HookSitesForEngine(Uc);
    ClearEngineKstructWatches(Uc);
    {
        std::lock_guard<std::mutex> G(gEngineIrqlLock);
        if (!Uc) gEngineIrqlMap.clear();
        else gEngineIrqlMap.erase(Uc);
    }
    gEngineIrqlEpoch.fetch_add(1, std::memory_order_release);
}

void UnicornEmu::InstallSysModExecHook(uc_engine* Uc) {
    if (!Uc) Uc = PrimaryEngine;
    if (!Uc || MappedSysMods.empty()) return;
    uint64_t MinBase = UINT64_MAX;
    uint64_t MaxEnd = 0;
    for (const auto& Mod : MappedSysMods) {
        if (Mod.UcBase < MinBase) MinBase = Mod.UcBase;
        if (Mod.UcBase + Mod.Size > MaxEnd) MaxEnd = Mod.UcBase + Mod.Size;
    }
    if (MinBase >= MaxEnd) return;
    uc_hook Hh = 0;
    uc_err HookErr = uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)Hooks::OnSysModExec, nullptr, MinBase, MaxEnd - 1);
    if (HookErr != UC_ERR_OK) {
        Logger::Log("{RED}InstallSysModExecHook [0x%llx..0x%llx] failed: %s{RESET}\n",
            MinBase, MaxEnd - 1, uc_strerror(HookErr));
    }
}

uc_engine* UnicornEmu::CreateEngine(uint32_t TcgBufferSizeBytes) {
    uc_engine* Uc = nullptr;
    uc_err Err = uc_open(UC_ARCH_X86, UC_MODE_64, &Uc);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}CreateEngine uc_open failed: %s{RESET}\n", uc_strerror(Err));
        return nullptr;
    }
    ClearCr8HookSitesForEngine(Uc);

    Err = (uc_err)uc_ctl_tlb_mode(Uc, UC_TLB_VIRTUAL);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}CreateEngine uc_ctl_tlb_mode failed: %s{RESET}\n", uc_strerror(Err));
    }

    uint32_t WorkerTcgBufSize = TcgBufferSizeBytes ? TcgBufferSizeBytes : (128u * 1024u * 1024u);
    Err = (uc_err)uc_ctl_set_tcg_buffer_size(Uc, WorkerTcgBufSize);
    if (Err != UC_ERR_OK) {
        Logger::Log("{YEL}CreateEngine TCG buffer size set failed: %s{RESET}\n", uc_strerror(Err));
    }

    {
        std::shared_lock<std::shared_mutex> Guard(RegionsLock);
        for (auto& Region : MappedRegions) {
            if (Region.HostPtr) {
                Err = uc_mem_map_ptr(Uc, Region.UcBase, Region.Size, Region.Perms, Region.HostPtr);
            } else {
                Err = uc_mem_map(Uc, Region.UcBase, Region.Size, Region.Perms);
                if (Err == UC_ERR_OK && PrimaryEngine && IsPrimaryEngineSafeOnCurrentThread()) {
                    uint8_t* TempBuf = (uint8_t*)malloc((size_t)Region.Size);
                    if (TempBuf) {
                        if (uc_mem_read(PrimaryEngine, Region.UcBase, TempBuf, (size_t)Region.Size) == UC_ERR_OK)
                            uc_mem_write(Uc, Region.UcBase, TempBuf, (size_t)Region.Size);
                        free(TempBuf);
                    }
                }
            }
            if (Err != UC_ERR_OK) {
                Logger::Log("{RED}CreateEngine region '%s' mapping failed: %s{RESET}\n", Region.Name.c_str(), uc_strerror(Err));
            } else {
                UnicornMem::ApplyProtectionOverridesToNewEngine(Uc, Region.UcBase, Region.Size);
            }
        }
    }

    SetupHooks(Uc);
    SetupGdt(Uc);
    SetupIdt(Uc);
    SetupSegmentRegisters(Uc);
    SetupControlRegisters(Uc);
    SetupMsrs(Uc);
    GuestPageTables::ApplyCr3OverridesToEngine(Uc);
    // Keep global MsrStore intact across worker CreateEngine() calls

    {
        uc_hook Hh;
    if (KevlarGlobal::GdbPort != 0 || GdbStub::IsActive()) {
        GdbStub::AttachEngine(Uc);
    }
        InstallSysModExecHook(Uc);

        uc_err RdtscErr = uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnRdtsc, nullptr, 1, 0, UC_X86_INS_RDTSC);
        if (RdtscErr != UC_ERR_OK) {
            Logger::Log("{RED}CreateEngine: RDTSC hook failed: %s{RESET}\n", uc_strerror(RdtscErr));
        }

        RdtscErr = uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnRdtsc, (void*)(uintptr_t)1, 1, 0, UC_X86_INS_RDTSCP);
        if (RdmsrInsnHookSupported) {
            uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnRdmsr, nullptr, 1, 0, UC_X86_INS_RDMSR);
        }
        if (WrmsrInsnHookSupported) {
            uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnWrmsr, nullptr, 1, 0, UC_X86_INS_WRMSR);
        }
        if (RdtscErr != UC_ERR_OK) {
            Logger::Log("{RED}CreateEngine: RDTSCP hook failed: %s{RESET}\n", uc_strerror(RdtscErr));
        }

        if (!MappedSysMods.empty()) {
            Logger::Log("{GRN}CreateEngine: installed OnSysModExec for %llu system modules + RDTSC/RDTSCP{RESET}\n",
                (uint64_t)MappedSysMods.size());
        }
        uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)Hooks::OnHypervisorSharedPageRead, nullptr,
            HYPERVISOR_SHARED_PAGE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000 - 1);
        InstallBatchExecutionHooks(Uc);
        if (!KevlarGlobal::WatchRvas.empty()) {
            ExecTrace::InstallWatchRvaHooks(Uc, KevlarGlobal::WatchRvas);
        }
    }

    return Uc;
}

void UnicornEmu::SetupHooks(uc_engine* Uc) {
    uc_hook Hh;
    if (KevlarGlobal::GdbPort != 0 || GdbStub::IsActive()) {
        GdbStub::AttachEngine(Uc);
    }

    uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)Hooks::OnSentinelExec, nullptr,
        SENTINEL_BASE_UC, SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 1);

    uc_hook_add(Uc, &Hh, UC_HOOK_MEM_FETCH_UNMAPPED, (void*)Hooks::OnMemFetchUnmapped, nullptr, 1, 0);
    uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ_UNMAPPED, (void*)Hooks::OnMemReadUnmapped, nullptr, 1, 0);
    uc_hook_add(Uc, &Hh, UC_HOOK_MEM_WRITE_UNMAPPED, (void*)Hooks::OnMemWriteUnmapped, nullptr, 1, 0);
    uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ_PROT | UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT,
        (void*)Hooks::OnMemAccessProt, nullptr, 1, 0);
    uc_hook_add(Uc, &Hh, UC_HOOK_INTR, (void*)Hooks::OnInterrupt, nullptr, 1, 0);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnSyscall, nullptr, 1, 0, UC_X86_INS_SYSCALL);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnIn, nullptr, 1, 0, UC_X86_INS_IN);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnOut, nullptr, 1, 0, UC_X86_INS_OUT);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnCpuid, nullptr, 1, 0, UC_X86_INS_CPUID);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnVmEnter, nullptr, 1, 0, UC_X86_INS_VMRESUME);
    uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnVmExit, nullptr, 1, 0, UC_X86_INS_VMXOFF);
}

void UnicornEmu::SetupGdt(uc_engine* Uc) {
    if (!GdtMemory) {
        GdtMemory = _aligned_malloc(0x1000, 0x1000);
        memset(GdtMemory, 0, 0x1000);

        uint64_t* GdtEntries = (uint64_t*)GdtMemory;
        GdtEntries[0] = 0x0000000000000000ULL;
        GdtEntries[1] = 0x0000000000000000ULL;
        GdtEntries[2] = 0x00209A0000000000ULL;
        GdtEntries[3] = 0x0000920000000000ULL;
        GdtEntries[4] = 0x00CFFA000000FFFFULL;
        GdtEntries[5] = 0x00CFF2000000FFFFULL;
        GdtEntries[6] = 0x0020FA0000000000ULL;
        GdtEntries[7] = 0x0000000000000000ULL;

        uint64_t TssBase = GDT_BASE_UC + 0x200;
        uint32_t TssLimit = 0x67;
        uint64_t TssDescLow =
            ((uint64_t)(TssLimit & 0xFFFF)) |
            ((uint64_t)(TssBase & 0xFFFF) << 16) |
            ((uint64_t)((TssBase >> 16) & 0xFF) << 32) |
            ((uint64_t)0x89 << 40) |
            ((uint64_t)((TssLimit >> 16) & 0xF) << 48) |
            ((uint64_t)((TssBase >> 24) & 0xFF) << 56);
        uint64_t TssDescHigh =
            ((uint64_t)((TssBase >> 32) & 0xFFFFFFFF)) |
            ((uint64_t)0 << 32);
        GdtEntries[8] = TssDescLow;
        GdtEntries[9] = TssDescHigh;

        uc_err Err = uc_mem_map_ptr(Uc, GDT_BASE_UC, 0x1000, UC_PROT_ALL, GdtMemory);
        if (Err != UC_ERR_OK) {
            Logger::Log("{RED}GDT mapping failed: %s{RESET}\n", uc_strerror(Err));
            return;
        }

        MappedRegions.push_back({ GDT_BASE_UC, 0x1000, GdtMemory, "GDT", UC_PROT_ALL });
        UnicornMem::TrackExisting(GDT_BASE_UC, GdtMemory, 0x1000, "GDT");
    }

    uc_x86_mmr Gdtr = { 0 };
    Gdtr.base = GDT_BASE_UC;
    Gdtr.limit = 10 * 8 - 1;
    uc_reg_write(Uc, UC_X86_REG_GDTR, &Gdtr);
}

static uint64_t FindKiPageFaultRva(const uint8_t* HostNtosBase, uint64_t NtosSize) {
    if (!HostNtosBase || NtosSize < 0x1000) return 0;
    auto Dos = (PIMAGE_DOS_HEADER)HostNtosBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > NtosSize)
        return 0;
    auto Nt = (PIMAGE_NT_HEADERS)(HostNtosBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    auto Sec = IMAGE_FIRST_SECTION(Nt);
    for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; S++) {
        if (memcmp(Sec[S].Name, ".text", 5) == 0 && (Sec[S].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            uint64_t SecStart = Sec[S].VirtualAddress;
            uint64_t SecEnd = SecStart + Sec[S].Misc.VirtualSize;
            if (SecEnd > NtosSize) SecEnd = NtosSize;
            for (uint64_t Off = SecStart + 0x10; Off + 3 < SecEnd; Off++) {
                // Match `mov <gpr>, cr2` (0F 20 D0..D7) preceded within 0x120 bytes by `sub rsp, 0x150|0x158` (48 81 EC 50/58 01 00 00)
                if (HostNtosBase[Off] == 0x0F && HostNtosBase[Off + 1] == 0x20 &&
                    HostNtosBase[Off + 2] >= 0xD0 && HostNtosBase[Off + 2] <= 0xD7) {
                    uint64_t SearchStart = (Off > SecStart + 0x120) ? (Off - 0x120) : SecStart;
                    for (uint64_t Back = Off; Back >= SearchStart + 7; Back--) {
                        if (HostNtosBase[Back] == 0x48 && HostNtosBase[Back + 1] == 0x81 && HostNtosBase[Back + 2] == 0xEC &&
                            (HostNtosBase[Back + 3] == 0x50 || HostNtosBase[Back + 3] == 0x58) &&
                            HostNtosBase[Back + 4] == 0x01 && HostNtosBase[Back + 5] == 0x00 && HostNtosBase[Back + 6] == 0x00) {
                            // Look immediately before `sub rsp, 0x150` for `sub rsp, 8` (48 83 EC 08) + push rbp/rsi
                            uint64_t EntryLimit = (Back > SecStart + 0x14) ? (Back - 0x14) : SecStart;
                            for (uint64_t E = Back; E >= EntryLimit + 4; E--) {
                                if (HostNtosBase[E - 4] == 0x48 && HostNtosBase[E - 3] == 0x83 &&
                                    HostNtosBase[E - 2] == 0xEC && HostNtosBase[E - 1] == 0x08) {
                                    return E - 4;
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
    }
    return 0;
}

static uint64_t FindKxUnexpectedInterrupt0Rva(const uint8_t* HostNtosBase, uint64_t NtosSize) {
    if (!HostNtosBase || NtosSize < 0x1000) return 0;
    auto Dos = (PIMAGE_DOS_HEADER)HostNtosBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > NtosSize)
        return 0;
    auto Nt = (PIMAGE_NT_HEADERS)(HostNtosBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    auto Sec = IMAGE_FIRST_SECTION(Nt);
    for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; S++) {
        if (memcmp(Sec[S].Name, ".text", 5) == 0 && (Sec[S].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            uint64_t SecStart = Sec[S].VirtualAddress;
            uint64_t SecEnd = SecStart + Sec[S].Misc.VirtualSize;
            if (SecEnd > NtosSize) SecEnd = NtosSize;
            for (uint64_t Off = SecStart; Off + 256 * 8 <= SecEnd; Off++) {
                if (HostNtosBase[Off + 0] == 0x6A && HostNtosBase[Off + 1] == 0x00 && HostNtosBase[Off + 2] == 0x55 && HostNtosBase[Off + 3] == 0xE9 &&
                    HostNtosBase[Off + 8] == 0x6A && HostNtosBase[Off + 9] == 0x01 && HostNtosBase[Off + 10] == 0x55 && HostNtosBase[Off + 11] == 0xE9 &&
                    HostNtosBase[Off + 16] == 0x6A && HostNtosBase[Off + 17] == 0x02 && HostNtosBase[Off + 18] == 0x55 && HostNtosBase[Off + 19] == 0xE9) {
                    return Off;
                }
            }
            break;
        }
    }
    return 0;
}

#pragma pack(push, 1)
struct KiInitIdtEntryRaw {
    uint8_t Vec;
    uint8_t Dpl;
    uint8_t Ist;
    uint8_t Pad[5];
    uint64_t RealHandler;
    uint64_t ShadowHandler;
};
#pragma pack(pop)

static const KiInitIdtEntryRaw* FindKiInitIdtTable(const uint8_t* HostNtosBase, uint64_t NtosSize, uint64_t NtosBase, uint64_t& OutImgBase) {
    OutImgBase = 0;
    if (!HostNtosBase || NtosSize < 0x1000) return nullptr;
    auto Dos = (PIMAGE_DOS_HEADER)HostNtosBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > NtosSize)
        return nullptr;
    auto Nt = (PIMAGE_NT_HEADERS64)(HostNtosBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    uint64_t PeImgBase = Nt->OptionalHeader.ImageBase;
    auto Sec = IMAGE_FIRST_SECTION(Nt);

    auto ZeroPad5 = [](const KiInitIdtEntryRaw& E) {
        return E.Pad[0] == 0 && E.Pad[1] == 0 && E.Pad[2] == 0 && E.Pad[3] == 0 && E.Pad[4] == 0;
    };
    auto DetectBase = [&](uint64_t Va) -> uint64_t {
        if (NtosBase && Va >= NtosBase + 0x1000 && Va < NtosBase + NtosSize) return NtosBase;
        if (PeImgBase && Va >= PeImgBase + 0x1000 && Va < PeImgBase + NtosSize) return PeImgBase;
        return 0;
    };

    for (int Pass = 0; Pass < 2; Pass++) {
        for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; S++) {
            bool IsInitData = (memcmp(Sec[S].Name, "INITDATA", 8) == 0);
            if ((Pass == 0 && !IsInitData) || (Pass == 1 && (Sec[S].Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0))
                continue;
            uint64_t SecStart = Sec[S].VirtualAddress;
            uint64_t SecEnd = SecStart + Sec[S].Misc.VirtualSize;
            if (SecEnd > NtosSize) SecEnd = NtosSize;
            for (uint64_t Off = SecStart; Off + 5 * sizeof(KiInitIdtEntryRaw) <= SecEnd; Off += 8) {
                const auto* T = (const KiInitIdtEntryRaw*)(HostNtosBase + Off);
                if (T[0].Vec == 0 && T[0].Dpl == 0 && T[0].Ist == 0 && ZeroPad5(T[0]) &&
                    T[1].Vec == 1 && T[1].Dpl == 0 && ZeroPad5(T[1]) &&
                    T[2].Vec == 2 && T[2].Dpl == 0 && T[2].Ist == 3 && ZeroPad5(T[2]) &&
                    T[3].Vec == 3 && T[3].Dpl == 3 && T[3].Ist == 0 && ZeroPad5(T[3]) &&
                    T[4].Vec == 4 && T[4].Dpl == 3 && T[4].Ist == 0 && ZeroPad5(T[4])) {
                    uint64_t Base = DetectBase(T[0].RealHandler);
                    if (Base && DetectBase(T[1].RealHandler) == Base && DetectBase(T[2].RealHandler) == Base) {
                        OutImgBase = Base;
                        return T;
                    }
                }
            }
        }
    }
    return nullptr;
}

static void PopulateIdtEntriesForModule(void* Mem, uint64_t NtosBase, uint64_t NtosSize, const uint8_t* HostNtosBase) {
    if (!Mem) return;
    struct IdtEntry16 {
        uint16_t OffsetLow;
        uint16_t Selector;
        uint8_t Ist;
        uint8_t TypeAttr;
        uint16_t OffsetMid;
        uint32_t OffsetHigh;
        uint32_t Reserved;
    };
    auto IdtEntries = (IdtEntry16*)Mem;
    auto SetIdtEntry = [&](int Vector, uint64_t Addr, uint8_t Ist, uint8_t TypeAttr) {
        IdtEntries[Vector].OffsetLow = (uint16_t)(Addr & 0xFFFF);
        IdtEntries[Vector].Selector = 0x10;
        IdtEntries[Vector].Ist = Ist;
        IdtEntries[Vector].TypeAttr = TypeAttr;
        IdtEntries[Vector].OffsetMid = (uint16_t)((Addr >> 16) & 0xFFFF);
        IdtEntries[Vector].OffsetHigh = (uint32_t)((Addr >> 32) & 0xFFFFFFFF);
        IdtEntries[Vector].Reserved = 0;
    };
    auto ClampRva = [NtosSize](uint64_t Rva) -> uint64_t {
        if (NtosSize == 0 || Rva < NtosSize) return Rva;
        uint64_t Window = (NtosSize > 0x2000) ? (NtosSize - 0x2000) : 0x1000;
        return 0x1000 + (Rva % Window);
    };

    uint64_t KxUnexpRva = FindKxUnexpectedInterrupt0Rva(HostNtosBase, NtosSize);
    uint64_t TableImgBase = 0;
    const KiInitIdtEntryRaw* IdtTable = FindKiInitIdtTable(HostNtosBase, NtosSize, NtosBase, TableImgBase);

    if (IdtTable && TableImgBase) {
        for (int I = 0; I < 256; I++) {
            uint64_t Rva = KxUnexpRva ? (KxUnexpRva + (uint64_t)I * 8ULL) : ClampRva(0x40a600 + ((uint64_t)I * 0x100));
            SetIdtEntry(I, NtosBase + Rva, 0, 0x8E);
        }
        int Count = 0;
        uint64_t Rva1 = 0, Rva2 = 0, RvaE = 0, Rva20 = 0, RvaE1 = 0;
        for (int K = 0; K < 64; K++) {
            const auto& E = IdtTable[K];
            if (E.RealHandler < TableImgBase + 0x1000 || E.RealHandler >= TableImgBase + NtosSize)
                break;
            uint64_t Rva = E.RealHandler - TableImgBase;
            uint8_t TypeAttr = (uint8_t)(0x8E | ((E.Dpl & 3) << 5));
            SetIdtEntry(E.Vec, NtosBase + Rva, E.Ist, TypeAttr);
            if (E.Vec == 0x01) Rva1 = Rva;
            else if (E.Vec == 0x02) Rva2 = Rva;
            else if (E.Vec == 0x0E) RvaE = Rva;
            else if (E.Vec == 0x20) Rva20 = Rva;
            else if (E.Vec == 0xE1) RvaE1 = Rva;
            Count++;
        }
        Logger::Log("{CYN}IDT: loaded KiInitIdtTable (%d entries, KxUnexp0=nt+0x%llx, [1]=0x%llx [2]=0x%llx [0e]=0x%llx [20]=0x%llx [e1]=0x%llx){RESET}\n",
            Count, KxUnexpRva, Rva1, Rva2, RvaE, Rva20, RvaE1);
        return;
    }

    uint64_t PageFaultRva = FindKiPageFaultRva(HostNtosBase, NtosSize);
    if (PageFaultRva == 0) PageFaultRva = 0x40dd00;
    else {
        Logger::Log("{CYN}IDT: resolved KiPageFault at ntoskrnl+0x%llx{RESET}\n", PageFaultRva);
    }
    struct { int Vector; uint64_t Rva; uint8_t Ist; uint8_t TypeAttr; } Handlers[] = {
        {  0, 0x40a600, 0, 0x8E },
        {  1, 0x40a940, 0, 0x8E },
        {  2, 0x40ae40, 3, 0x8E },
        {  3, 0x40b340, 0, 0x8E },
        {  4, 0x40b680, 0, 0x8E },
        {  5, 0x40b9c0, 0, 0x8E },
        {  6, 0x40c040, 0, 0x8E },
        {  7, 0x40c680, 0, 0x8E },
        {  8, 0x40c980, 1, 0x8E },
        {  9, 0x40cc80, 0, 0x8E },
        { 10, 0x40cf80, 0, 0x8E },
        { 11, 0x40d280, 0, 0x8E },
        { 12, 0x40d640, 0, 0x8E },
        { 13, 0x40d9c0, 0, 0x8E },
        { 14, PageFaultRva, 0, 0x8E },
        { 16, 0x40e4c0, 0, 0x8E },
        { 17, 0x40e880, 0, 0x8E },
        { 18, 0x40ebc0, 2, 0x8E },
        { 19, 0x40f840, 0, 0x8E },
        { 20, 0x40fC00, 0, 0x8E },
    };
    for (int I = 32; I < 256; I++) {
        uint64_t Rva = KxUnexpRva ? (KxUnexpRva + (uint64_t)I * 8ULL) : ClampRva(0x40a600 + ((uint64_t)I * 0x100));
        SetIdtEntry(I, NtosBase + Rva, 0, 0x8E);
    }
    for (const auto& H : Handlers) {
        SetIdtEntry(H.Vector, NtosBase + ClampRva(H.Rva), H.Ist, H.TypeAttr);
    }
}

void UnicornEmu::RefreshIdtForNtoskrnl(uc_engine* Uc) {
    if (!IdtMemory) return;
    uint64_t NtosBase = SYSMOD_BASE_UC;
    uint64_t NtosSize = 0;
    const uint8_t* HostNtosBase = nullptr;
    for (const auto& Mod : MappedSysMods) {
        std::string Lower = Mod.Name;
        for (char& C : Lower) C = (char)tolower((unsigned char)C);
        if (Lower.find("ntoskrnl") != std::string::npos) {
            NtosBase = Mod.UcBase;
            NtosSize = Mod.Size;
            HostNtosBase = (const uint8_t*)UnicornMem::UcToHost(NtosBase);
            break;
        }
    }
    PopulateIdtEntriesForModule(IdtMemory, NtosBase, NtosSize, HostNtosBase);
    uc_engine* TargetUc = Uc ? Uc : PrimaryEngine;
    if (TargetUc) {
        uc_mem_write(TargetUc, IDT_BASE_UC, IdtMemory, 0x1000);
    }
}

void UnicornEmu::SetupIdt(uc_engine* Uc) {
    if (!IdtMemory) {
        IdtMemory = _aligned_malloc(0x1000, 0x1000);
        memset(IdtMemory, 0, 0x1000);

        struct IdtEntry {
            uint16_t OffsetLow;
            uint16_t Selector;
            uint8_t Ist;
            uint8_t TypeAttr;
            uint16_t OffsetMid;
            uint32_t OffsetHigh;
            uint32_t Reserved;
        };

        uint64_t NtosBase = SYSMOD_BASE_UC;
        struct { int Vector; uint64_t Rva; uint8_t Ist; uint8_t TypeAttr; } Handlers[] = {
            {  0, 0x40a600, 0, 0x8E },
            {  1, 0x40a940, 0, 0x8E },
            {  2, 0x40ae40, 3, 0x8E },
            {  3, 0x40b340, 0, 0x8E },
            {  4, 0x40b680, 0, 0x8E },
            {  5, 0x40b9c0, 0, 0x8E },
            {  6, 0x40c040, 0, 0x8E },
            {  7, 0x40c680, 0, 0x8E },
            {  8, 0x40c980, 1, 0x8E },
            {  9, 0x40cc80, 0, 0x8E },
            { 10, 0x40cf80, 0, 0x8E },
            { 11, 0x40d280, 0, 0x8E },
            { 12, 0x40d640, 0, 0x8E },
            { 13, 0x40d9c0, 0, 0x8E },
            { 14, 0x40dd00, 0, 0x8E },
            { 16, 0x40e4c0, 0, 0x8E },
            { 17, 0x40e880, 0, 0x8E },
            { 18, 0x40ebc0, 2, 0x8E },
            { 19, 0x40f840, 0, 0x8E },
            { 20, 0x40fC00, 0, 0x8E },
        };

        auto IdtEntries = (IdtEntry*)IdtMemory;
        for (auto& H : Handlers) {
            uint64_t Addr = NtosBase + H.Rva;
            IdtEntries[H.Vector].OffsetLow = (uint16_t)(Addr & 0xFFFF);
            IdtEntries[H.Vector].Selector = 0x10;
            IdtEntries[H.Vector].Ist = H.Ist;
            IdtEntries[H.Vector].TypeAttr = H.TypeAttr;
            IdtEntries[H.Vector].OffsetMid = (uint16_t)((Addr >> 16) & 0xFFFF);
            IdtEntries[H.Vector].OffsetHigh = (uint32_t)((Addr >> 32) & 0xFFFFFFFF);
            IdtEntries[H.Vector].Reserved = 0;
        }

        for (int I = 32; I < 256; I++) {
            uint64_t Addr = NtosBase + 0x40a600 + (I * 0x100);
            IdtEntries[I].OffsetLow = (uint16_t)(Addr & 0xFFFF);
            IdtEntries[I].Selector = 0x10;
            IdtEntries[I].Ist = 0;
            IdtEntries[I].TypeAttr = 0x8E;
            IdtEntries[I].OffsetMid = (uint16_t)((Addr >> 16) & 0xFFFF);
            IdtEntries[I].OffsetHigh = (uint32_t)((Addr >> 32) & 0xFFFFFFFF);
            IdtEntries[I].Reserved = 0;
        }

        uc_err Err = uc_mem_map_ptr(Uc, IDT_BASE_UC, 0x1000, UC_PROT_ALL, IdtMemory);
        if (Err != UC_ERR_OK) {
            Logger::Log("{RED}IDT mapping failed: %s{RESET}\n", uc_strerror(Err));
            return;
        }

        MappedRegions.push_back({ IDT_BASE_UC, 0x1000, IdtMemory, "IDT", UC_PROT_ALL });
        UnicornMem::TrackExisting(IDT_BASE_UC, IdtMemory, 0x1000, "IDT");
    }

    uc_x86_mmr Idtr = { 0 };
    Idtr.base = IDT_BASE_UC;
    Idtr.limit = 256 * 16 - 1;
    uc_reg_write(Uc, UC_X86_REG_IDTR, &Idtr);
}

void UnicornEmu::SetupSegmentRegisters(uc_engine* Uc) {
    uint16_t Cs = 0x10;
    uint16_t Ds = 0x2B;
    uint16_t Ss = 0x18;
    uint16_t Es = 0x2B;
    uint16_t Fs = 0x53;
    uint16_t Gs = 0x2B;

    uc_reg_write(Uc, UC_X86_REG_CS, &Cs);
    uc_reg_write(Uc, UC_X86_REG_DS, &Ds);
    uc_reg_write(Uc, UC_X86_REG_SS, &Ss);
    uc_reg_write(Uc, UC_X86_REG_ES, &Es);
    uc_reg_write(Uc, UC_X86_REG_FS, &Fs);
    uc_reg_write(Uc, UC_X86_REG_GS, &Gs);

    uint64_t GsBase = KPCR_BASE_UC;
    uc_reg_write(Uc, UC_X86_REG_GS_BASE, &GsBase);

    uint16_t Tr = 0x40;
    uc_reg_write(Uc, UC_X86_REG_TR, &Tr);

    uint16_t Ldtr = 0x00;
    uc_reg_write(Uc, UC_X86_REG_LDTR, &Ldtr);
}

void UnicornEmu::SetupControlRegisters(uc_engine* Uc) {
    uint64_t Cr0 = 0x80050033;
    uint64_t Cr3 = 0x1AD002;
    uint64_t Cr4 = 0x370678;
    uint64_t Cr8 = 0;

    uc_reg_write(Uc, UC_X86_REG_CR0, &Cr0);
    uc_reg_write(Uc, UC_X86_REG_CR3, &Cr3);
    uc_reg_write(Uc, UC_X86_REG_CR4, &Cr4);
    uc_reg_write(Uc, UC_X86_REG_CR8, &Cr8);
}

void UnicornEmu::SetupMsrs(uc_engine* Uc) {
    struct MsrEntry {
        uint32_t Id;
        uint64_t Val;
    };

    MsrEntry MsrTable[] = {
        { 0x3A,        0x1 },
        { 0x1C8,       0 },
        { 0x1C9,       0 },
        { 0x1D9,       0 },
        { 0x122,       0 },
        { 0x1DB,       0 },
        { 0x1DC,       0 },
        { 0x1DD,       0 },
        { 0x1DE,       0 },
        { 0xC0000082,  SYSMOD_BASE_UC + 0x411a00 },
        { 0xC0000080,  0xD01 },
        { 0xC0000081,  0x0023001000000000ULL },
        { 0xC0000083,  0 },
        { 0xC0000084,  0x4700 },
        { 0xC0000103,  0 },
        { 0x277,       0x0007040600070406ULL },
        { 0x1B,        0xFEE00D00 },
        { 0x1A0,       0x850089 },
        { 0x48,        0 },
        { 0x10A,       0x1 },
        { 0x480,       0 },
        { 0x481,       0 },
        { 0x482,       0 },
        { 0x483,       0 },
        { 0x484,       0 },
        { 0x485,       0 },
        { 0x486,       0 },
        { 0x487,       0 },
        { 0x488,       0 },
        { 0x489,       0 },
        { 0x48A,       0 },
        { 0x48B,       0 },
        { 0x48C,       0 },
        { 0x48D,       0 },
        { 0xC0010114,  0 },
        { 0x570,       0 },
        { 0x571,       0 },
        { 0x572,       0 },
        { 0x560,       0 },
        { 0x561,       0 },
        { 0x580,       0 },
        { 0x581,       0 },
        { 0x582,       0 },
        { 0x583,       0 },
        { 0xCE,        0x00050A2200000000ULL },
        { 0xE7,        0 },
        { 0xE8,        0 },
        { 0x38D,       0 },
        { 0x38E,       0 },
        { 0x38F,       0 },
        { 0x309,       0 },
        { 0x30A,       0 },
        { 0x30B,       0 },
    };

    for (auto& Entry : MsrTable) {
        uc_x86_msr MsrVal;
        MsrVal.rid = Entry.Id;
        uint64_t Stored = GetMsrValue(nullptr, Entry.Id);
        MsrVal.value = (Stored != 0) ? Stored : Entry.Val;
        uc_err Err = uc_reg_write(Uc, UC_X86_REG_MSR, &MsrVal);
        if (Err != UC_ERR_OK) {
            Logger::Log("{RED}MSR 0x%x write failed: %s{RESET}\n", Entry.Id, uc_strerror(Err));
        }
    }
}

