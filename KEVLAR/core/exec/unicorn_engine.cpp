#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_partition.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/sse2_fastpath.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include "core/exec/instruction_emulator.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/dirty_page_tracker.h"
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
    std::atomic<uint64_t> RegionsMutationEpoch{ 1 };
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
void* CfgStubMemory = nullptr;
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
        NotifyMappedRegionsMutated();
    }

    CfgStubMemory = _aligned_malloc(CFG_STUB_PAGE_SIZE, 0x1000);
    if (!CfgStubMemory) {
        Logger::Log("{RED}Failed to allocate CFG stub page{RESET}\n");
        return false;
    }
    memset(CfgStubMemory, 0xC3, CFG_STUB_PAGE_SIZE);
    uint8_t* CfgHost = (uint8_t*)CfgStubMemory;
    CfgHost[0x20] = 0xC3; // CFG_CHECK_STUB_UC (+0x020): ret
    CfgHost[0x30] = 0xFF; // CFG_DISPATCH_STUB_UC (+0x030): jmp rax
    CfgHost[0x31] = 0xE0;
    CfgHost[0x40] = 0x0F; // WHP_NESTED_VMMCALL_STUB_UC (+0x040): vmmcall
    CfgHost[0x41] = 0x01;
    CfgHost[0x42] = 0xD9;

    Err = uc_mem_map_ptr(PrimaryEngine, CFG_STUB_PAGE_UC, CFG_STUB_PAGE_SIZE, UC_PROT_READ | UC_PROT_EXEC, CfgStubMemory);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}CFG stub page mapping failed: %s{RESET}\n", uc_strerror(Err));
        return false;
    }

    {
        std::unique_lock<std::shared_mutex> RLock(RegionsLock);
        MappedRegions.push_back({ CFG_STUB_PAGE_UC, CFG_STUB_PAGE_SIZE, CfgStubMemory, "CfgStubs", UC_PROT_READ | UC_PROT_EXEC });
        NotifyMappedRegionsMutated();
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
        NotifyMappedRegionsMutated();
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
    KevlarBackend::CancelAllActiveWhpBackends();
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
    KevlarBackend::WhpSharedPartition::Instance().Shutdown();
    GdbStub::DetachEngine(PrimaryEngine);
    if (PrimaryEngine) {
        uc_close(PrimaryEngine);
        PrimaryEngine = nullptr;
    }

    if (SentinelMemory) {
        _aligned_free(SentinelMemory);
        SentinelMemory = nullptr;
    }
    if (CfgStubMemory) {
        _aligned_free(CfgStubMemory);
        CfgStubMemory = nullptr;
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
        NotifyMappedRegionsMutated();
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
            }
        }
    }
    UnicornMem::ApplyAllProtectionOverridesToNewEngine(Uc);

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
        if (KevlarMem::GetActiveWriteHookTracker() != nullptr) {
            static auto OnWorkerDirtyMemWrite = [](uc_engine*, uc_mem_type Type, uint64_t Address, int Size, int64_t, void*) {
                if (Type == UC_MEM_WRITE && Size > 0) {
                    if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
                        Tracker->OnPreWrite(Address, static_cast<uint64_t>(Size));
                    }
                }
            };
            using WriteHookFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
            static WriteHookFn WriteHookPtr = OnWorkerDirtyMemWrite;
            uc_hook_add(Uc, &Hh, UC_HOOK_MEM_WRITE, (void*)WriteHookPtr, nullptr, 1, 0);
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

