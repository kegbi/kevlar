#include "core/exec/whp_partition.h"

#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_coverage.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>

#include <cstdio>

namespace KevlarBackend {

WhpSharedPartition& WhpSharedPartition::Instance() {
    static WhpSharedPartition sInstance;
    return sInstance;
}

WhpSharedPartition::~WhpSharedPartition() {
    Shutdown();
}

bool WhpSharedPartition::IsInitialized() const noexcept {
    std::shared_lock<std::shared_mutex> Lock(PartLock_);
    return Initialized_;
}

bool WhpSharedPartition::ConfigureAndCreateVps(
    const WhpDynLoad::WhpProbeResult& ProbeRes,
    uint32_t RequestedVps,
    std::string& OutErr,
    bool EnableMsrActionList,
    bool EnablePerfmonLbr,
    bool EnableNestedSvm,
    bool AllowNestedFallback)
{
    HRESULT Hr = Api_.CreatePartition(&Part_);
    if (FAILED(Hr) || !Part_) {
        char Buf[64] = {};
        std::snprintf(Buf, sizeof(Buf), "create_partition_failed_0x%08lx", (unsigned long)Hr);
        OutErr = Buf;
        return false;
    }

    WHV_PARTITION_PROPERTY Prop{};
    Prop.ProcessorCount = RequestedVps;
    Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeProcessorCount, &Prop, sizeof(Prop));
    if (FAILED(Hr)) {
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        char Buf[64] = {};
        std::snprintf(Buf, sizeof(Buf), "set_processor_count_%u_failed_0x%08lx", RequestedVps, (unsigned long)Hr);
        OutErr = Buf;
        return false;
    }

    bool AppliedNestedSvm = false;
    if (EnableNestedSvm) {
        Prop = {};
        Prop.NestedVirtualization = TRUE;
        Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeNestedVirtualization, &Prop, sizeof(Prop.NestedVirtualization));
        if (SUCCEEDED(Hr)) {
            Prop = {};
            Prop.LocalApicEmulationMode = WHvX64LocalApicEmulationModeXApic;
            Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeLocalApicEmulationMode, &Prop, sizeof(Prop.LocalApicEmulationMode));
        }
        if (SUCCEEDED(Hr)) {
            AppliedNestedSvm = true;
        } else {
            Api_.DeletePartition(Part_);
            Part_ = nullptr;
            if (AllowNestedFallback) {
                Logger::Log("{YEL}[WHP] Nested SVM partition properties rejected hr=0x%08lX; falling back to flat WHP{RESET}\n", Hr);
                return ConfigureAndCreateVps(ProbeRes, RequestedVps, OutErr, EnableMsrActionList, EnablePerfmonLbr, false, false);
            }
            char Buf[64] = {};
            std::snprintf(Buf, sizeof(Buf), "nested_svm_prop_failed_0x%08lx", (unsigned long)Hr);
            OutErr = Buf;
            return false;
        }
    }

    WHV_EXTENDED_VM_EXITS Ext{};
    Ext.ExceptionExit = 1;
    Ext.X64CpuidExit = 1;
    if (!AppliedNestedSvm) {
        // Under Nested SVM, L1's cold init executes WRMSR EFER/VM_HSAVE_PA natively while L2 MSRs
        // are 100% trapped by SVM's 8 KiB MSRPM + hardware out-of-range MSR intercepts.
        Ext.X64MsrExit = 1;
    }
    if (SupportsRdtscExit_) {
        Ext.X64RdtscExit = 1;
    }
    Prop = {};
    Prop.ExtendedVmExits.AsUINT64 = Ext.AsUINT64 & ProbeRes.ExtendedVmExits;
    Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeExtendedVmExits, &Prop, sizeof(Prop));
    if (FAILED(Hr)) {
        Logger::Log("{YEL}[WHP] SetExtendedVmExits failed hr=0x%08lX (val=0x%llx){RESET}\n",
            Hr, (unsigned long long)Prop.ExtendedVmExits.AsUINT64);
    }

    const uint64_t WantExc =
        (1ULL << 0)  | // #DE
        (1ULL << 1)  | // #DB
        (1ULL << 3)  | // #BP
        (1ULL << 6)  | // #UD
        (1ULL << 13) | // #GP
        (1ULL << 14) | // #PF
        (1ULL << 17) | // #AC
        (1ULL << 19);  // #XM
    Prop = {};
    Prop.ExceptionExitBitmap = WantExc & ProbeRes.ExceptionExitBitmap;
    Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeExceptionExitBitmap, &Prop, sizeof(Prop));
    if (FAILED(Hr)) {
        Logger::Log("{YEL}[WHP] SetExceptionExitBitmap failed hr=0x%08lX{RESET}\n", Hr);
    }

    if (!AppliedNestedSvm) {
        WHV_X64_MSR_EXIT_BITMAP Msr{};
        Msr.UnhandledMsrs = 1;
        Msr.TscMsrRead = 1;
        Msr.TscMsrWrite = 1;
        Prop = {};
        Prop.X64MsrExitBitmap.AsUINT64 = Msr.AsUINT64 & ProbeRes.X64MsrExitBitmap;
        Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeX64MsrExitBitmap, &Prop, sizeof(Prop));
        if (FAILED(Hr)) {
            Logger::Log("{YEL}[WHP] SetX64MsrExitBitmap failed hr=0x%08lX{RESET}\n", Hr);
        }
    }

    bool AppliedMsrActionList = false;
    if (!AppliedNestedSvm && EnableMsrActionList) {
        // Intercept GP/Fixed PMCs. Note: Hyper-V WHP rejects 0xE7/0xE8 (IA32_MPERF/APERF)
        // and 0x1D9 (IA32_DEBUGCTL) at SetupPartition with 0xC0350006, so they are excluded.
        static constexpr uint32_t kInterceptMsrs[] = {
            0xC1u, 0xC2u, 0xC3u, 0xC4u,
            0x309u, 0x30Au, 0x30Bu,
        };
        WHV_MSR_ACTION_ENTRY MsrActions[sizeof(kInterceptMsrs) / sizeof(kInterceptMsrs[0])]{};
        for (size_t I = 0; I < (sizeof(kInterceptMsrs) / sizeof(kInterceptMsrs[0])); ++I) {
            MsrActions[I].Index = kInterceptMsrs[I];
            MsrActions[I].ReadAction = WHvMsrActionExit;
            MsrActions[I].WriteAction = WHvMsrActionExit;
            MsrActions[I].Reserved = 0;
        }
        Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeMsrActionList, MsrActions, sizeof(MsrActions));
        if (SUCCEEDED(Hr)) {
            AppliedMsrActionList = true;
        } else {
            Logger::Log("{YEL}[WHP] MsrActionList rejected hr=0x%08lX; continuing without PMC intercepts{RESET}\n", Hr);
        }
    }

    bool AppliedPerfmonLbr = false;
    if (!AppliedNestedSvm && EnablePerfmonLbr && ProbeRes.SupportsLbr) {
        Prop = {};
        Prop.ProcessorPerfmonFeatures.LbrSupport = 1;
        Hr = Api_.SetPartitionProperty(Part_, WHvPartitionPropertyCodeProcessorPerfmonFeatures, &Prop.ProcessorPerfmonFeatures, sizeof(Prop.ProcessorPerfmonFeatures));
        if (SUCCEEDED(Hr)) {
            AppliedPerfmonLbr = true;
        } else {
            Logger::Log("{YEL}[WHP] ProcessorPerfmonFeatures(LbrSupport) rejected hr=0x%08lX; continuing without LBR{RESET}\n", Hr);
        }
    }

    Hr = Api_.SetupPartition(Part_);
    if (FAILED(Hr)) {
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        if (AppliedNestedSvm && AllowNestedFallback) {
            Logger::Log("{YEL}[WHP] SetupPartition failed (hr=0x%08lX) with Nested SVM; falling back to flat WHP{RESET}\n", Hr);
            return ConfigureAndCreateVps(ProbeRes, RequestedVps, OutErr, EnableMsrActionList, EnablePerfmonLbr, false, false);
        }
        if (AppliedPerfmonLbr) {
            Logger::Log("{YEL}[WHP] SetupPartition failed (hr=0x%08lX) with LbrSupport; retrying without it{RESET}\n", Hr);
            return ConfigureAndCreateVps(ProbeRes, RequestedVps, OutErr, EnableMsrActionList, false, false, false);
        }
        if (AppliedMsrActionList) {
            Logger::Log("{YEL}[WHP] SetupPartition failed (hr=0x%08lX) with MsrActionList; retrying without it{RESET}\n", Hr);
            return ConfigureAndCreateVps(ProbeRes, RequestedVps, OutErr, false, false, false, false);
        }
        char Buf[64] = {};
        std::snprintf(Buf, sizeof(Buf), "setup_partition_failed_0x%08lx", (unsigned long)Hr);
        OutErr = Buf;
        return false;
    }
    SupportsLbr_ = AppliedPerfmonLbr;
    NestedSvmActive_ = AppliedNestedSvm;

    // Lazy VP creation: create only VP0 upfront; VP1..N are created on demand in AcquireVp.
    Hr = Api_.CreateVirtualProcessor(Part_, 0, 0);
    if (FAILED(Hr)) {
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        char Buf[64] = {};
        std::snprintf(Buf, sizeof(Buf), "create_vp_0_failed_0x%08lx", (unsigned long)Hr);
        OutErr = Buf;
        return false;
    }
    VpCount_ = RequestedVps;
    VpCreatedMask_ = 1u;
    return true;
}

bool WhpSharedPartition::EnsureInitialized(std::string* OutErr) {
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (Initialized_) return true;
    }
    std::unique_lock<std::shared_mutex> WriteLock(PartLock_);
    if (Initialized_) return true;

    LARGE_INTEGER InitFreq{}, InitStart{};
    QueryPerformanceFrequency(&InitFreq);
    QueryPerformanceCounter(&InitStart);

    const auto& ProbeRes = WhpDynLoad::Probe();
    const auto* LoadedApi = WhpDynLoad::GetApi();
    if (!ProbeRes.Available || !LoadedApi) {
        if (OutErr) *OutErr = ProbeRes.Reason.empty() ? "whp_unavailable" : ProbeRes.Reason;
        return false;
    }
    Api_ = *LoadedApi;
    const bool NeedDirtyTracking = !KevlarGlobal::ReplayIoctlJsonPath.empty();
    UseHwDirtyTracking_ = NeedDirtyTracking && ProbeRes.SupportsDirtyPageTracking && Api_.QueryGpaRangeDirtyBitmap != nullptr;
    EnableRxDirtyFallback_ = NeedDirtyTracking && !UseHwDirtyTracking_;
    SupportsVpStateXsave_ = ProbeRes.HasVpStateExports && Api_.GetVirtualProcessorState && Api_.SetVirtualProcessorState;
    SupportsLegacyXsave_ = ProbeRes.HasLegacyXsaveExports && Api_.GetVirtualProcessorXsaveState && Api_.SetVirtualProcessorXsaveState;
    SupportsRdtscExit_ = ProbeRes.SupportsRdtscExit;

    WhpDynLoad::NestedVirtPolicy NestedPolicy = WhpDynLoad::NestedVirtPolicy::Auto;
    (void)WhpDynLoad::ParseNestedVirtPolicy(KevlarGlobal::WhpNestedMode.c_str(), NestedPolicy);
    if (NestedPolicy == WhpDynLoad::NestedVirtPolicy::On && !ProbeRes.SupportsNestedSvm) {
        if (OutErr) *OutErr = "nested_svm_unsupported";
        return false;
    }
    const bool WantNestedSvm = (NestedPolicy != WhpDynLoad::NestedVirtPolicy::Off) && ProbeRes.SupportsNestedSvm;
    const bool AllowNestedFallback = (NestedPolicy == WhpDynLoad::NestedVirtPolicy::Auto);

    std::string Err;
    bool Ok = false;
    for (uint32_t Candidate : { kWhpMaxSharedVps, 4u, 1u }) {
        if (ConfigureAndCreateVps(ProbeRes, Candidate, Err, true, true, WantNestedSvm, AllowNestedFallback)) {
            Ok = true;
            break;
        }
    }
    if (!Ok) {
        if (OutErr) *OutErr = Err.empty() ? "whp_partition_init_failed" : Err;
        return false;
    }

    if (!PtMgr_.Initialize(Api_, Part_)) {
        if (OutErr) *OutErr = "pt_pool_init_failed";
        for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
            if ((VpCreatedMask_ & (1u << Vp)) != 0u && Api_.DeleteVirtualProcessor) {
                Api_.DeleteVirtualProcessor(Part_, Vp);
            }
        }
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        VpCount_ = 0;
        VpCreatedMask_ = 0;
        NestedSvmActive_ = false;
        return false;
    }
    if (NestedSvmActive_ && !NestedSvm_.Initialize(Api_, Part_)) {
        if (OutErr) *OutErr = "nested_svm_init_failed";
        PtMgr_.Shutdown(&Api_, Part_);
        for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
            if ((VpCreatedMask_ & (1u << Vp)) != 0u && Api_.DeleteVirtualProcessor) {
                Api_.DeleteVirtualProcessor(Part_, Vp);
            }
        }
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        VpCount_ = 0;
        VpCreatedMask_ = 0;
        NestedSvmActive_ = false;
        return false;
    }
    NestedNptActive_ = false;
    NptHooksSynced_.store(false, std::memory_order_release);
    if (NestedSvmActive_ && ProbeRes.SupportsNpt1Gb) {
        if (NestedNpt_.Initialize(Api_, Part_)) {
            NestedNptActive_ = true;
        } else {
            Logger::Log("{YEL}[WHP-NPT] Failed to initialize L1 NPT; continuing with NpEnable=0{RESET}\n");
        }
    }
    if (!PtMgr_.SyncMappedRegions(Api_, Part_, UseHwDirtyTracking_, EnableRxDirtyFallback_)) {
        if (OutErr) *OutErr = "sync_regions_failed";
        if (NestedNptActive_) {
            NestedNpt_.Shutdown(&Api_, Part_);
            NestedNptActive_ = false;
        }
        if (NestedSvmActive_) {
            NestedSvm_.Shutdown(&Api_, Part_);
        }
        PtMgr_.Shutdown(&Api_, Part_);
        for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
            if ((VpCreatedMask_ & (1u << Vp)) != 0u && Api_.DeleteVirtualProcessor) {
                Api_.DeleteVirtualProcessor(Part_, Vp);
            }
        }
        Api_.DeletePartition(Part_);
        Part_ = nullptr;
        VpCount_ = 0;
        VpCreatedMask_ = 0;
        NestedSvmActive_ = false;
        return false;
    }

    {
        std::lock_guard<std::mutex> VpGuard(VpLock_);
        VpInUseMask_ = 0;
    }
    Initialized_ = true;
    KevlarTelemetry::SetWhpNestedSvm(NestedSvmActive_);
    LARGE_INTEGER InitEnd{};
    QueryPerformanceCounter(&InitEnd);
    const double InitSec = (InitFreq.QuadPart > 0)
        ? (static_cast<double>(InitEnd.QuadPart - InitStart.QuadPart) / static_cast<double>(InitFreq.QuadPart))
        : 0.0;
    KevlarTelemetry::SetWhpInitSeconds(InitSec);
    Logger::Log("{GRN}[WHP] Shared partition ready (vps=%u, nested_svm=%d, hw_dirty=%d, xsave_vp_state=%d, rdtsc_exit=%d, lbr=%d, init=%.3fs){RESET}\n",
        VpCount_, NestedSvmActive_ ? 1 : 0, UseHwDirtyTracking_ ? 1 : 0, SupportsVpStateXsave_ ? 1 : 0, SupportsRdtscExit_ ? 1 : 0, SupportsLbr_ ? 1 : 0, InitSec);
    return true;
}

bool WhpSharedPartition::EnsureVpColdInitialized(uint32_t VpIndex) {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_ || !NestedSvmActive_) return true;
    const auto& ProbeRes = WhpDynLoad::Probe();
    WHV_PROCESSOR_XSAVE_FEATURES XsaveCaps{};
    XsaveCaps.AsUINT64 = ProbeRes.XsaveFeatures;
    return NestedSvm_.EnsureVpColdInitialized(Api_, Part_, VpIndex, XsaveCaps.XsaveSupport != 0);
}

void WhpSharedPartition::SyncNestedNptHooks() {
    if (!NestedNptActive_) return;
    bool Expected = false;
    if (!NptHooksSynced_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel)) {
        return;
    }
    bool Changed = false;
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (!Initialized_ || !Part_ || !NestedNptActive_) return;
        if (WhpNodeCoverage::Instance().IsNptSplitMode()) {
            auto TranslateCb = [](void* Ctx, uint64_t Gva, uint64_t& OutGpa) -> bool {
                return static_cast<WhpGpaPageTableManager*>(Ctx)->TranslateGva(Gva, OutGpa);
            };
            const size_t SplitPages = WhpNodeCoverage::Instance().BindNptSplitPages(NestedNpt_, TranslateCb, &PtMgr_);
            if (SplitPages > 0) {
                Logger::Log("{CYN}[WHP-NPT] Armed %zu stealth split-exec coverage page(s){RESET}\n", SplitPages);
                Changed = true;
            }
        }
        if (KevlarGlobal::WatchDrvWrites && KevlarGlobal::WatchDrvHiRva > KevlarGlobal::WatchDrvLoRva) {
            const uint64_t StartVa = (DRIVER_BASE_UC + KevlarGlobal::WatchDrvLoRva) & ~0xFFFULL;
            const uint64_t EndVa = (DRIVER_BASE_UC + KevlarGlobal::WatchDrvHiRva + 0xFFFULL) & ~0xFFFULL;
            size_t Armed = 0;
            for (uint64_t PageVa = StartVa; PageVa < EndVa; PageVa += 0x1000ULL) {
                uint64_t Gpa = 0;
                if (PtMgr_.TranslateGva(PageVa, Gpa) && NestedNpt_.ArmWriteWatchPage(Gpa)) {
                    ++Armed;
                }
            }
            if (Armed > 0) {
                Logger::Log("{CYN}[WHP-NPT] Armed %zu write-watch page(s) for --watch-drv-writes{RESET}\n", Armed);
                Changed = true;
            }
        }
    }
    if (Changed) {
        BumpTlbEpoch();
    }
}

void WhpSharedPartition::Shutdown() {
    std::unique_lock<std::shared_mutex> WriteLock(PartLock_);
    if (!Part_ && !Initialized_) return;
    if (Part_ && Api_.CancelRunVirtualProcessor) {
        for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
            if ((VpCreatedMask_ & (1u << Vp)) != 0u) {
                Api_.CancelRunVirtualProcessor(Part_, Vp, 0);
            }
        }
    }
    if (NestedNptActive_) {
        NestedNpt_.Shutdown(Part_ ? &Api_ : nullptr, Part_);
        NestedNptActive_ = false;
    }
    NptHooksSynced_.store(false, std::memory_order_release);
    if (NestedSvmActive_) {
        NestedSvm_.Shutdown(Part_ ? &Api_ : nullptr, Part_);
    }
    PtMgr_.Shutdown(Part_ ? &Api_ : nullptr, Part_);
    if (Part_) {
        for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
            if ((VpCreatedMask_ & (1u << Vp)) != 0u && Api_.DeleteVirtualProcessor) {
                Api_.DeleteVirtualProcessor(Part_, Vp);
            }
        }
        if (Api_.DeletePartition) {
            Api_.DeletePartition(Part_);
        }
        Part_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> VpGuard(VpLock_);
        VpInUseMask_ = 0;
    }
    VpCount_ = 0;
    VpCreatedMask_ = 0;
    NestedSvmActive_ = false;
    Initialized_ = false;
}

bool WhpSharedPartition::AcquireVp(uint32_t& OutVpIndex, bool PreferVp0) {
    // Hold PartLock_ before VpLock_ to match EnsureInitialized/Shutdown lock ordering.
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_) return false;
    const uint32_t Count = VpCount_;
    std::lock_guard<std::mutex> VpGuard(VpLock_);
    auto TryClaim = [&](uint32_t Vp) -> bool {
        const uint32_t Bit = 1u << Vp;
        if ((VpInUseMask_ & Bit) != 0u) return false;
        if ((VpCreatedMask_ & Bit) == 0u) {
            if (!Api_.CreateVirtualProcessor) return false;
            const HRESULT Hr = Api_.CreateVirtualProcessor(Part_, Vp, 0);
            if (FAILED(Hr)) {
                Logger::Log("{YEL}[WHP] Lazy CreateVirtualProcessor(vp=%u) failed hr=0x%08lX{RESET}\n", Vp, Hr);
                return false;
            }
            VpCreatedMask_ |= Bit;
        }
        VpInUseMask_ |= Bit;
        OutVpIndex = Vp;
        return true;
    };
    if (PreferVp0 && Count > 0 && TryClaim(0u)) {
        return true;
    }
    for (uint32_t Vp = 1u; Vp < Count; ++Vp) {
        if (TryClaim(Vp)) {
            return true;
        }
    }
    if (Count > 0 && TryClaim(0u)) {
        return true;
    }
    return false;
}

void WhpSharedPartition::ReleaseVp(uint32_t VpIndex) {
    if (VpIndex >= 32u) return;
    std::lock_guard<std::mutex> VpGuard(VpLock_);
    VpInUseMask_ &= ~(1u << VpIndex);
}

void WhpSharedPartition::CancelVp(uint32_t VpIndex) {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_ || !Api_.CancelRunVirtualProcessor || VpIndex >= VpCount_) return;
    uint32_t Created = 0;
    {
        std::lock_guard<std::mutex> VpGuard(VpLock_);
        Created = VpCreatedMask_;
    }
    if ((Created & (1u << VpIndex)) == 0u) return;
    Api_.CancelRunVirtualProcessor(Part_, VpIndex, 0);
}

void WhpSharedPartition::CancelAllVps() {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_ || !Api_.CancelRunVirtualProcessor) return;
    uint32_t ActiveMask = 0;
    {
        std::lock_guard<std::mutex> VpGuard(VpLock_);
        ActiveMask = VpInUseMask_ & VpCreatedMask_;
    }
    for (uint32_t Vp = 0; Vp < VpCount_; ++Vp) {
        if ((ActiveMask & (1u << Vp)) != 0u) {
            Api_.CancelRunVirtualProcessor(Part_, Vp, 0);
        }
    }
}

bool WhpSharedPartition::SyncRegions(bool* OutPtesInvalidated) {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_) return false;
    return PtMgr_.SyncMappedRegions(Api_, Part_, UseHwDirtyTracking_, EnableRxDirtyFallback_, OutPtesInvalidated);
}

void WhpSharedPartition::NotifyMemoryLayoutChanged() {
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (!Initialized_ || !Part_) return;
        PtMgr_.SyncMappedRegions(Api_, Part_, UseHwDirtyTracking_, EnableRxDirtyFallback_, nullptr);
        PtMgr_.RefreshProtections();
    }
    BumpTlbEpoch();
    CancelAllVps();
}

void WhpSharedPartition::NotifyPageOverride(uint64_t PageVa, bool Present, void* HostPage, uint32_t UcPerms) {
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (!Initialized_ || !Part_) return;
        PtMgr_.ApplyPageOverride(Api_, Part_, PageVa, Present, HostPage, UcPerms);
    }
    BumpTlbEpoch();
    CancelAllVps();
}

void WhpSharedPartition::NotifyRangeUnmap(uint64_t StartVa, uint64_t Size) {
    bool Changed = false;
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (!Initialized_ || !Part_) return;
        Changed = PtMgr_.UnmapRange(StartVa, Size);
    }
    if (Changed) {
        BumpTlbEpoch();
        CancelAllVps();
    }
}

void WhpSharedPartition::NotifyPageOverridesBatch(const WhpPageOverrideItem* Items, size_t Count) {
    bool Changed = false;
    {
        std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
        if (!Initialized_ || !Part_) return;
        Changed = PtMgr_.ApplyPageOverridesBatch(Api_, Part_, Items, Count);
    }
    if (Changed) {
        BumpTlbEpoch();
        CancelAllVps();
    }
}

uint64_t WhpSharedPartition::QueryAndSyncDirtyPages(KevlarMem::DirtyPageTracker& Tracker) {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_ || !UseHwDirtyTracking_) return 0;
    return PtMgr_.QueryAndSyncDirtyPages(Api_, Part_, Tracker);
}

void WhpSharedPartition::ClearDirtyBitmaps() {
    std::shared_lock<std::shared_mutex> ReadLock(PartLock_);
    if (!Initialized_ || !Part_ || !UseHwDirtyTracking_) return;
    PtMgr_.ClearDirtyBitmaps(Api_, Part_);
}

} // namespace KevlarBackend
