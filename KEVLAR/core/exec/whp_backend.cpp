#include "core/exec/whp_backend.h"

#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_exit_dispatch.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>

namespace KevlarBackend {
namespace {

std::mutex gActiveWhpMu;
std::vector<WhpBackend*> gActiveWhpBackends;
thread_local bool gInWhpExec = false;

void RegisterActiveWhp(WhpBackend* B) {
    std::lock_guard<std::mutex> Guard(gActiveWhpMu);
    if (std::find(gActiveWhpBackends.begin(), gActiveWhpBackends.end(), B) == gActiveWhpBackends.end()) {
        gActiveWhpBackends.push_back(B);
    }
}

void UnregisterActiveWhp(WhpBackend* B) {
    std::lock_guard<std::mutex> Guard(gActiveWhpMu);
    auto It = std::find(gActiveWhpBackends.begin(), gActiveWhpBackends.end(), B);
    if (It != gActiveWhpBackends.end()) {
        gActiveWhpBackends.erase(It);
    }
}

WHV_REGISTER_NAME MapGprToWhp(size_t Idx) noexcept {
    static constexpr WHV_REGISTER_NAME kGprs[16] = {
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterRbp, WHvX64RegisterRsp,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
    };
    return kGprs[Idx & 15u];
}

int MapGprToUc(size_t Idx) noexcept {
    static constexpr int kUcGprs[16] = {
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    };
    return kUcGprs[Idx & 15u];
}

bool MapCpuRegToWhp(CpuReg Reg, WHV_REGISTER_NAME& OutName) noexcept {
    switch (Reg) {
    case CpuReg::Rax: OutName = WHvX64RegisterRax; return true;
    case CpuReg::Rbx: OutName = WHvX64RegisterRbx; return true;
    case CpuReg::Rcx: OutName = WHvX64RegisterRcx; return true;
    case CpuReg::Rdx: OutName = WHvX64RegisterRdx; return true;
    case CpuReg::Rsi: OutName = WHvX64RegisterRsi; return true;
    case CpuReg::Rdi: OutName = WHvX64RegisterRdi; return true;
    case CpuReg::Rbp: OutName = WHvX64RegisterRbp; return true;
    case CpuReg::Rsp: OutName = WHvX64RegisterRsp; return true;
    case CpuReg::R8:  OutName = WHvX64RegisterR8;  return true;
    case CpuReg::R9:  OutName = WHvX64RegisterR9;  return true;
    case CpuReg::R10: OutName = WHvX64RegisterR10; return true;
    case CpuReg::R11: OutName = WHvX64RegisterR11; return true;
    case CpuReg::R12: OutName = WHvX64RegisterR12; return true;
    case CpuReg::R13: OutName = WHvX64RegisterR13; return true;
    case CpuReg::R14: OutName = WHvX64RegisterR14; return true;
    case CpuReg::R15: OutName = WHvX64RegisterR15; return true;
    case CpuReg::Rip: OutName = WHvX64RegisterRip; return true;
    case CpuReg::Rflags: OutName = WHvX64RegisterRflags; return true;
    case CpuReg::Cr0: OutName = WHvX64RegisterCr0; return true;
    case CpuReg::Cr2: OutName = WHvX64RegisterCr2; return true;
    case CpuReg::Cr3: OutName = WHvX64RegisterCr3; return true;
    case CpuReg::Cr4: OutName = WHvX64RegisterCr4; return true;
    case CpuReg::Cr8: OutName = WHvX64RegisterCr8; return true;
    case CpuReg::Dr0: OutName = WHvX64RegisterDr0; return true;
    case CpuReg::Dr1: OutName = WHvX64RegisterDr1; return true;
    case CpuReg::Dr2: OutName = WHvX64RegisterDr2; return true;
    case CpuReg::Dr3: OutName = WHvX64RegisterDr3; return true;
    case CpuReg::Dr6: OutName = WHvX64RegisterDr6; return true;
    case CpuReg::Dr7: OutName = WHvX64RegisterDr7; return true;
    case CpuReg::KernelGsBase: OutName = WHvX64RegisterKernelGsBase; return true;
    case CpuReg::Efer: OutName = WHvX64RegisterEfer; return true;
    case CpuReg::Xcr0: OutName = WHvX64RegisterXCr0; return true;
    default: return false;
    }
}

WHV_REGISTER_NAME MapXmmToWhp(size_t Idx) noexcept {
    return static_cast<WHV_REGISTER_NAME>(WHvX64RegisterXmm0 + static_cast<int>(Idx));
}

bool IsSegmentCpuReg(CpuReg Reg, WHV_REGISTER_NAME& OutName) noexcept {
    switch (Reg) {
    case CpuReg::Cs: OutName = WHvX64RegisterCs; return true;
    case CpuReg::Ds: OutName = WHvX64RegisterDs; return true;
    case CpuReg::Es: OutName = WHvX64RegisterEs; return true;
    case CpuReg::Fs: OutName = WHvX64RegisterFs; return true;
    case CpuReg::Gs: OutName = WHvX64RegisterGs; return true;
    case CpuReg::Ss: OutName = WHvX64RegisterSs; return true;
    case CpuReg::Tr: OutName = WHvX64RegisterTr; return true;
    case CpuReg::Ldtr: OutName = WHvX64RegisterLdtr; return true;
    case CpuReg::FsBase: OutName = WHvX64RegisterFs; return true;
    case CpuReg::GsBase: OutName = WHvX64RegisterGs; return true;
    default: return false;
    }
}

void CopySegFromWhp(const WHV_X64_SEGMENT_REGISTER& Src, SegmentReg& Dst) noexcept {
    Dst.Selector = Src.Selector;
    Dst.Attributes = Src.Attributes;
    Dst.Limit = Src.Limit;
    Dst.Base = Src.Base;
}

void CopySegToWhp(const SegmentReg& Src, WHV_X64_SEGMENT_REGISTER& Dst,
                  uint16_t DefaultSel, uint16_t DefaultAttr, uint32_t DefaultLimit, uint64_t DefaultBase) noexcept {
    Dst = {};
    Dst.Selector = Src.Selector ? Src.Selector : DefaultSel;
    Dst.Attributes = DefaultAttr;
    Dst.Limit = DefaultLimit;
    Dst.Base = Src.Base ? Src.Base : DefaultBase;
}

void CopySegToVmcb(const SegmentReg& Src, SvmVmcbSegment& Dst,
                   uint16_t DefaultSel, uint16_t DefaultWhpAttr, uint32_t DefaultLimit, uint64_t DefaultBase) noexcept {
    Dst.Selector = Src.Selector ? Src.Selector : DefaultSel;
    Dst.Attrib = WhpSegAttrToSvm(DefaultWhpAttr);
    Dst.Limit = DefaultLimit;
    Dst.Base = Src.Base ? Src.Base : DefaultBase;
}

void CopySegFromVmcb(const SvmVmcbSegment& Src, SegmentReg& Dst) noexcept {
    Dst.Selector = Src.Selector;
    Dst.Attributes = SvmSegAttrToWhp(Src.Attrib);
    Dst.Limit = Src.Limit;
    Dst.Base = Src.Base;
}

uint64_t* VmcbU64Ptr(SvmVmcb* Vmcb, WHV_REGISTER_NAME Name) noexcept {
    if (!Vmcb) return nullptr;
    switch (Name) {
    case WHvX64RegisterRax:    return &Vmcb->Rax;
    case WHvX64RegisterRsp:    return &Vmcb->Rsp;
    case WHvX64RegisterRip:    return &Vmcb->Rip;
    case WHvX64RegisterRflags: return &Vmcb->Rflags;
    case WHvX64RegisterCr0:    return &Vmcb->Cr0;
    case WHvX64RegisterCr2:    return &Vmcb->Cr2;
    case WHvX64RegisterCr3:    return &Vmcb->Cr3;
    case WHvX64RegisterCr4:    return &Vmcb->Cr4;
    case WHvX64RegisterEfer:   return &Vmcb->Efer;
    case WHvX64RegisterDr6:    return &Vmcb->Dr6;
    case WHvX64RegisterDr7:    return &Vmcb->Dr7;
    default: return nullptr;
    }
}

} // namespace

void CancelAllActiveWhpBackends() {
    std::lock_guard<std::mutex> Guard(gActiveWhpMu);
    for (WhpBackend* B : gActiveWhpBackends) {
        if (B) B->Stop();
    }
}

void CancelWhpBackendsForOsTid(DWORD OsTid) {
    if (OsTid == 0) return;
    std::lock_guard<std::mutex> Guard(gActiveWhpMu);
    for (WhpBackend* B : gActiveWhpBackends) {
        if (B && B->GetOwnerOsTid() == OsTid) B->Stop();
    }
}

void NotifyWhpMemoryLayoutChanged() {
    auto& Shared = WhpSharedPartition::Instance();
    if (!Shared.IsInitialized()) return;
    Shared.NotifyMemoryLayoutChanged();
}

void NotifyWhpPageOverride(uint64_t PageVa, bool Present, void* HostPage, uint32_t UcPerms) {
    auto& Shared = WhpSharedPartition::Instance();
    if (!Shared.IsInitialized()) return;
    Shared.NotifyPageOverride(PageVa, Present, HostPage, UcPerms);
}

void NotifyWhpRangeUnmap(uint64_t StartVa, uint64_t Size) {
    auto& Shared = WhpSharedPartition::Instance();
    if (!Shared.IsInitialized()) return;
    Shared.NotifyRangeUnmap(StartVa, Size);
}

void NotifyWhpPageOverridesBatch(const WhpPageOverrideItem* Items, size_t Count) {
    if (!Items || Count == 0) return;
    auto& Shared = WhpSharedPartition::Instance();
    if (!Shared.IsInitialized()) return;
    Shared.NotifyPageOverridesBatch(Items, Count);
}

bool IsCurrentThreadRunningWhp() noexcept {
    return gInWhpExec;
}

bool IsWhpAvxActiveOnCurrentThread() noexcept {
    if (!gInWhpExec) return false;
    WHV_PROCESSOR_XSAVE_FEATURES XsaveCaps{};
    XsaveCaps.AsUINT64 = WhpDynLoad::Probe().XsaveFeatures;
    return XsaveCaps.AvxSupport != 0;
}

ScopedWhpExecThread::ScopedWhpExecThread() noexcept : Prev(gInWhpExec) {
    gInWhpExec = true;
}

ScopedWhpExecThread::~ScopedWhpExecThread() noexcept {
    gInWhpExec = Prev;
}

WhpBackend::WhpBackend(uc_engine* ShadowUc, bool AllowUnicornFallback, bool PreferVp0)
    : ShadowUc_(ShadowUc),
      AllowUnicornFallback_(AllowUnicornFallback),
      PreferVp0_(PreferVp0) {}

WhpBackend::~WhpBackend() {
    Shutdown();
}

bool WhpBackend::Initialize() {
    if (Initialized_) return true;

    auto& Shared = WhpSharedPartition::Instance();
    if (!Shared.EnsureInitialized(&LastInitError_)) {
        return false;
    }

    uint32_t AcquiredVp = 0xFFFFFFFFu;
    if (!Shared.AcquireVp(AcquiredVp, PreferVp0_)) {
        LastInitError_ = "no_free_whp_vp";
        return false;
    }

    Api_ = Shared.GetApi();
    Part_ = Shared.GetPartition();
    VpIndex_ = AcquiredVp;
    OwnerOsTid_ = GetCurrentThreadId();
    UseHwDirtyTracking_ = Shared.UseHwDirtyTracking();
    EnableRxDirtyFallback_ = Shared.EnableRxDirtyFallback();
    SupportsVpStateXsave_ = Shared.SupportsVpStateXsave();
    SupportsLegacyXsave_ = Shared.SupportsLegacyXsave();
    SupportsRdtscExit_ = Shared.SupportsRdtscExit();
    NestedSvmActive_ = Shared.IsNestedSvmActive();
    InL1Trap_ = false;
    LastSyncedCr8_ = 0;
    Vmcb_ = nullptr;
    L1LoopRip_ = 0;
    L1VmexitTrapRip_ = 0;

    if (NestedSvmActive_) {
        if (!Shared.EnsureVpColdInitialized(VpIndex_)) {
            Shared.ReleaseVp(VpIndex_);
            VpIndex_ = 0xFFFFFFFFu;
            Part_ = nullptr;
            NestedSvmActive_ = false;
            LastInitError_ = "nested_svm_vp_cold_init_failed";
            return false;
        }
        const NestedVpLayout L = Shared.GetNestedSvm().GetVpLayout(VpIndex_);
        Vmcb_ = L.Vmcb;
        L1LoopRip_ = L.L1LoopRip;
        L1VmexitTrapRip_ = L.L1VmexitTrapRip;
    }

    if (!Shared.SyncRegions()) {
        Shared.ReleaseVp(VpIndex_);
        VpIndex_ = 0xFFFFFFFFu;
        Part_ = nullptr;
        NestedSvmActive_ = false;
        Vmcb_ = nullptr;
        LastInitError_ = "sync_regions_failed";
        return false;
    }
    if (NestedSvmActive_) {
        Shared.SyncNestedNptHooks();
    }

    // Populate stealth hardware DR0..DR3 slots from --stop-rva and --watch-rva (merging duplicates).
    HostDrSlots_ = {};
    HostDrActiveMask_ = 0;
    auto AddHostDr = [&](uint64_t Rva, bool IsWatch, bool IsStop) {
        const uint64_t Va = DRIVER_BASE_UC + Rva;
        for (uint32_t I = 0; I < 4u; ++I) {
            if (HostDrSlots_[I].Active && HostDrSlots_[I].Va == Va) {
                HostDrSlots_[I].IsWatch |= IsWatch;
                HostDrSlots_[I].IsStop |= IsStop;
                return;
            }
        }
        for (uint32_t I = 0; I < 4u; ++I) {
            if (!HostDrSlots_[I].Active) {
                HostDrSlots_[I] = HostDrSlot{ Va, Rva, IsWatch, IsStop, true };
                HostDrActiveMask_ |= static_cast<uint8_t>(1u << I);
                return;
            }
        }
    };
    if (KevlarGlobal::HasStopRva) {
        AddHostDr(KevlarGlobal::StopRva, false, true);
    }
    for (uint64_t Rva : KevlarGlobal::WatchRvas) {
        AddHostDr(Rva, true, false);
    }

    RegisterActiveWhp(this);
    Registered_ = true;
    Initialized_ = true;
    return true;
}

void WhpBackend::Shutdown() {
    if (Registered_) {
        UnregisterActiveWhp(this);
        Registered_ = false;
    }
    if (VpIndex_ != 0xFFFFFFFFu) {
        WhpSharedPartition::Instance().ReleaseVp(VpIndex_);
        VpIndex_ = 0xFFFFFFFFu;
    }
    Part_ = nullptr;
    NestedSvmActive_ = false;
    InL1Trap_ = false;
    LastSyncedCr8_ = 0;
    Vmcb_ = nullptr;
    L1LoopRip_ = 0;
    L1VmexitTrapRip_ = 0;
    HostDrSlots_ = {};
    HostDrActiveMask_ = 0;
    Initialized_ = false;
}

bool WhpBackend::SyncRegions() {
    if (!Initialized_) return false;
    bool Invalidated = false;
    const bool Ok = WhpSharedPartition::Instance().SyncRegions(&Invalidated);
    if (Invalidated) FlushTlb();
    return Ok;
}

bool WhpBackend::SyncTlbEpochIfNeeded() {
    if (!Initialized_) return false;
    const uint64_t Cur = WhpSharedPartition::Instance().GetTlbEpoch();
    if (Cur == LocalTlbEpoch_) return false;
    LocalTlbEpoch_ = Cur;
    FlushTlb();
    return true;
}

uint64_t WhpBackend::QueryAndSyncDirtyPages(KevlarMem::DirtyPageTracker& Tracker) {
    if (!Initialized_ || !UseHwDirtyTracking_) return 0;
    return WhpSharedPartition::Instance().QueryAndSyncDirtyPages(Tracker);
}

WHV_REGISTER_NAME WhpBackend::GprRegName(size_t Idx) noexcept {
    return MapGprToWhp(Idx);
}

bool WhpBackend::GetVpRegs(const WHV_REGISTER_NAME* Names, uint32_t Count, WHV_REGISTER_VALUE* Vals) const {
    if (!Initialized_ || !Api_.GetVirtualProcessorRegisters || !Part_ || VpIndex_ == 0xFFFFFFFFu) return false;
    return SUCCEEDED(Api_.GetVirtualProcessorRegisters(Part_, VpIndex_, Names, Count, Vals));
}

bool WhpBackend::SetVpRegs(const WHV_REGISTER_NAME* Names, uint32_t Count, const WHV_REGISTER_VALUE* Vals) {
    if (!Initialized_ || !Api_.SetVirtualProcessorRegisters || !Part_ || VpIndex_ == 0xFFFFFFFFu) return false;
    return SUCCEEDED(Api_.SetVirtualProcessorRegisters(Part_, VpIndex_, Names, Count, Vals));
}

bool WhpBackend::GetVpU64(WHV_REGISTER_NAME Name, uint64_t& Out) const {
    WHV_REGISTER_VALUE Val{};
    if (!GetVpRegs(&Name, 1, &Val)) return false;
    Out = Val.Reg64;
    return true;
}

bool WhpBackend::SetVpU64(WHV_REGISTER_NAME Name, uint64_t Val) {
    WHV_REGISTER_VALUE RegVal{};
    RegVal.Reg64 = Val;
    return SetVpRegs(&Name, 1, &RegVal);
}

bool WhpBackend::QueryVpInNestedL2() const noexcept {
    if (!NestedSvmActive_ || !Initialized_) return false;
    uint64_t Ng = 0;
    if (!GetVpU64(WHvX64RegisterNestedGuestState, Ng)) return false;
    return (Ng & 2ULL) != 0ULL;
}

bool WhpBackend::IsGuestStateInVmcb() const noexcept {
    if (!NestedSvmActive_ || !Vmcb_) return false;
    return InL1Trap_ || !QueryVpInNestedL2();
}

bool WhpBackend::GetGuestU64(WHV_REGISTER_NAME Name, uint64_t& Out) const {
    if (IsGuestStateInVmcb()) {
        if (Name == WHvX64RegisterCr8 && Vmcb_) {
            Out = Vmcb_->VTpr & 0x0Fu;
            return true;
        }
        if (const uint64_t* Field = VmcbU64Ptr(Vmcb_, Name)) {
            Out = (Name == WHvX64RegisterEfer) ? (*Field & ~kSvmEferSvmeBit) : *Field;
            return true;
        }
    }
    if (!GetVpU64(Name, Out)) return false;
    if (NestedSvmActive_ && Name == WHvX64RegisterEfer) {
        Out &= ~kSvmEferSvmeBit;
    }
    return true;
}

bool WhpBackend::SetGuestU64(WHV_REGISTER_NAME Name, uint64_t Val) {
    if (NestedSvmActive_ && Name == WHvX64RegisterCr8 && Vmcb_) {
        const uint8_t Tpr = static_cast<uint8_t>(Val & 0x0Fu);
        Vmcb_->VTpr = Tpr;
        LastSyncedCr8_ = Tpr;
        return true;
    }
    if (NestedSvmActive_ && Name == WHvX64RegisterEfer) {
        Val |= kSvmBaseEferMask;
    }
    if (Name == WHvX64RegisterRflags) {
        Val |= 0x2ULL;
    }
    if (IsGuestStateInVmcb()) {
        if (uint64_t* Field = VmcbU64Ptr(Vmcb_, Name)) {
            *Field = Val;
            return true;
        }
    }
    return SetVpU64(Name, Val);
}

bool WhpBackend::BounceL2ToL1ForVmcbReload(uint64_t ResumeRip) {
    if (!NestedSvmActive_ || !Vmcb_ || !Initialized_) return false;
    if (!QueryVpInNestedL2()) {
        Vmcb_->Rip = ResumeRip;
        return SetVpU64(WHvX64RegisterRip, L1LoopRip_);
    }
    if (!SetVpU64(WHvX64RegisterRip, WHP_NESTED_VMMCALL_STUB_UC)) {
        return false;
    }
    WHV_RUN_VP_EXIT_CONTEXT Ex{};
    for (int Attempt = 0; Attempt < 4; ++Attempt) {
        std::memset(&Ex, 0, sizeof(Ex));
        const HRESULT Hr = Api_.RunVirtualProcessor(Part_, VpIndex_, &Ex, sizeof(Ex));
        if (FAILED(Hr)) return false;
        if (Ex.ExitReason == WHvRunVpExitReasonX64IoPortAccess &&
            Ex.IoPortAccess.PortNumber == kWhpNestedTrapPort &&
            Ex.VpContext.Rip == L1VmexitTrapRip_ &&
            Vmcb_->ExitCode == kSvmExitVmmcall) {
            Vmcb_->Rip = ResumeRip;
            return SetVpU64(WHvX64RegisterRip, L1LoopRip_);
        }
        if (Ex.ExitReason == WHvRunVpExitReasonCanceled) {
            continue;
        }
        Logger::Log("{RED}[WHP-SVM] BounceL2ToL1 unexpected exit reason=0x%x rip=0x%llx ec=0x%llx{RESET}\n",
            (unsigned)Ex.ExitReason, (unsigned long long)Ex.VpContext.Rip,
            (unsigned long long)Vmcb_->ExitCode);
        return false;
    }
    return false;
}

bool WhpBackend::ReadReg(CpuReg Reg, uint64_t& OutVal) const {
    if (Reg == CpuReg::Cr3) {
        OutVal = LogicalCr3_;
        return true;
    }
    if (NestedSvmActive_ && Reg == CpuReg::Cr0) {
        OutVal = LogicalCr0_;
        return true;
    }
    if (NestedSvmActive_ && Reg == CpuReg::Cr4) {
        OutVal = LogicalCr4_;
        return true;
    }
    if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
        switch (Reg) {
        case CpuReg::Dr0: OutVal = GuestDr_[0]; return true;
        case CpuReg::Dr1: OutVal = GuestDr_[1]; return true;
        case CpuReg::Dr2: OutVal = GuestDr_[2]; return true;
        case CpuReg::Dr3: OutVal = GuestDr_[3]; return true;
        case CpuReg::Dr6: OutVal = GuestDr_[6]; return true;
        case CpuReg::Dr7: OutVal = GuestDr_[7]; return true;
        default: break;
        }
    }
    WHV_REGISTER_NAME Name{};
    if (IsSegmentCpuReg(Reg, Name)) {
        if (IsGuestStateInVmcb()) {
            const SvmVmcbSegment* Seg = nullptr;
            switch (Name) {
            case WHvX64RegisterCs: Seg = &Vmcb_->Cs; break;
            case WHvX64RegisterDs: Seg = &Vmcb_->Ds; break;
            case WHvX64RegisterEs: Seg = &Vmcb_->Es; break;
            case WHvX64RegisterSs: Seg = &Vmcb_->Ss; break;
            default: break;
            }
            if (Seg) {
                OutVal = Seg->Selector;
                return true;
            }
        }
        WHV_REGISTER_VALUE Val{};
        if (!GetVpRegs(&Name, 1, &Val)) return false;
        OutVal = (Reg == CpuReg::FsBase || Reg == CpuReg::GsBase) ? Val.Segment.Base : Val.Segment.Selector;
        return true;
    }
    if (!MapCpuRegToWhp(Reg, Name)) return false;
    return GetGuestU64(Name, OutVal);
}

bool WhpBackend::WriteReg(CpuReg Reg, uint64_t Val) {
    if (Reg == CpuReg::Cr3) {
        LogicalCr3_ = Val;
        return true;
    }
    if (Reg == CpuReg::Cr0 && NestedSvmActive_) {
        LogicalCr0_ = Val;
        return SetGuestU64(WHvX64RegisterCr0, Val | 0x80000001ULL);
    }
    if (Reg == CpuReg::Cr4) {
        if (NestedSvmActive_) LogicalCr4_ = Val;
        return SetGuestU64(WHvX64RegisterCr4, SanitizeCr4(Val));
    }
    if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
        switch (Reg) {
        case CpuReg::Dr0: SetGuestDr(0, Val); return true;
        case CpuReg::Dr1: SetGuestDr(1, Val); return true;
        case CpuReg::Dr2: SetGuestDr(2, Val); return true;
        case CpuReg::Dr3: SetGuestDr(3, Val); return true;
        case CpuReg::Dr6: SetGuestDr(6, Val); return true;
        case CpuReg::Dr7: SetGuestDr(7, Val); return true;
        default: break;
        }
    }
    WHV_REGISTER_NAME Name{};
    if (IsSegmentCpuReg(Reg, Name)) {
        if (IsGuestStateInVmcb()) {
            SvmVmcbSegment* Seg = nullptr;
            switch (Name) {
            case WHvX64RegisterCs: Seg = &Vmcb_->Cs; break;
            case WHvX64RegisterDs: Seg = &Vmcb_->Ds; break;
            case WHvX64RegisterEs: Seg = &Vmcb_->Es; break;
            case WHvX64RegisterSs: Seg = &Vmcb_->Ss; break;
            default: break;
            }
            if (Seg) {
                Seg->Selector = static_cast<uint16_t>(Val);
                return true;
            }
        }
        WHV_REGISTER_VALUE Cur{};
        if (!GetVpRegs(&Name, 1, &Cur)) return false;
        if (Reg == CpuReg::FsBase || Reg == CpuReg::GsBase) Cur.Segment.Base = Val;
        else Cur.Segment.Selector = static_cast<uint16_t>(Val);
        return SetVpRegs(&Name, 1, &Cur);
    }
    if (!MapCpuRegToWhp(Reg, Name)) return false;
    return SetGuestU64(Name, Val);
}

bool WhpBackend::ReadGprs(std::array<uint64_t, 16>& Out) const {
    WHV_REGISTER_NAME Names[16];
    WHV_REGISTER_VALUE Vals[16]{};
    for (size_t I = 0; I < 16; ++I) Names[I] = MapGprToWhp(I);
    if (!GetVpRegs(Names, 16, Vals)) return false;
    for (size_t I = 0; I < 16; ++I) Out[I] = Vals[I].Reg64;
    if (IsGuestStateInVmcb()) {
        Out[0] = Vmcb_->Rax;
        Out[7] = Vmcb_->Rsp;
    }
    return true;
}

bool WhpBackend::WriteGprs(const std::array<uint64_t, 16>& In) {
    const bool UseVmcb = IsGuestStateInVmcb();
    WHV_REGISTER_NAME Names[16];
    WHV_REGISTER_VALUE Vals[16]{};
    uint32_t N = 0;
    for (size_t I = 0; I < 16; ++I) {
        if (UseVmcb && (I == 0 || I == 7)) continue;
        Names[N] = MapGprToWhp(I);
        Vals[N].Reg64 = In[I];
        ++N;
    }
    if (UseVmcb) {
        Vmcb_->Rax = In[0];
        Vmcb_->Rsp = In[7];
    }
    return (N == 0) || SetVpRegs(Names, N, Vals);
}

bool WhpBackend::ReadMem(uint64_t GuestVa, void* OutBuf, size_t Size) const {
    return GetPtMgr().ReadGuestMemory(GuestVa, OutBuf, Size);
}

bool WhpBackend::ReadU64Fast(uint64_t GuestVa, uint64_t& OutVal) const {
    const uint64_t CurMutEpoch = UnicornEmu::RegionsMutationEpoch.load(std::memory_order_acquire);
    if (CurMutEpoch == CachedSpanMutEpoch_ &&
        CachedSpanHost_ &&
        GuestVa >= CachedSpanBase_ &&
        GuestVa <= CachedSpanEnd_ - 8ULL &&
        CachedSpanEnd_ >= CachedSpanBase_ + 8ULL) {
        std::memcpy(&OutVal, CachedSpanHost_ + (GuestVa - CachedSpanBase_), 8);
        return true;
    }
    uint64_t Base = 0, AllocSize = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(GuestVa, Base, Host, AllocSize) && Host &&
        GuestVa >= Base && AllocSize >= 8ULL && GuestVa <= Base + AllocSize - 8ULL) {
        CachedSpanBase_ = Base;
        CachedSpanEnd_ = Base + AllocSize;
        CachedSpanHost_ = static_cast<const uint8_t*>(Host);
        CachedSpanMutEpoch_ = CurMutEpoch;
        std::memcpy(&OutVal, CachedSpanHost_ + (GuestVa - Base), 8);
        return true;
    }
    return GetPtMgr().ReadGuestMemory(GuestVa, &OutVal, 8);
}

bool WhpBackend::WriteMem(uint64_t GuestVa, const void* InBuf, size_t Size) {
    return GetPtMgr().WriteGuestMemory(GuestVa, InBuf, Size);
}

bool WhpBackend::MapHostMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot, void* HostPtr) {
    (void)GuestAddr; (void)Size; (void)Prot; (void)HostPtr;
    return SyncRegions();
}

bool WhpBackend::UnmapMemory(uint64_t GuestAddr, uint64_t Size) {
    (void)GuestAddr; (void)Size;
    return SyncRegions();
}

bool WhpBackend::ProtectMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot) {
    const uint32_t Mask = ToProtMask(Prot);
    bool Ok = true;
    for (uint64_t Off = 0; Off < Size; Off += 0x1000ULL) {
        if (!GetPtMgr().UpdatePageProtection(GuestAddr + Off, Mask)) Ok = false;
    }
    if (Ok) FlushTlb();
    return Ok;
}

RunSliceResult WhpBackend::RunSlice(uint64_t StartRip, uint64_t UntilRip, uint64_t TimeoutUs, size_t MaxInsns) {
    (void)TimeoutUs;
    (void)MaxInsns;
    StopRequested_.store(false, std::memory_order_release);
    if (!Initialized_) {
        RunSliceResult Res{};
        Res.Reason = RunExitReason::Error;
        Res.ExitRip = StartRip;
        Res.Detail = "whp_not_initialized";
        return Res;
    }
    return WhpExitDispatch::RunLoop(*this, StartRip, UntilRip);
}

void WhpBackend::Stop() {
    StopRequested_.store(true, std::memory_order_release);
    if (VpIndex_ != 0xFFFFFFFFu) {
        WhpSharedPartition::Instance().CancelVp(VpIndex_);
    }
}

void WhpBackend::FlushTlb() {
    if (!Initialized_) return;
    if (IsGuestStateInVmcb()) {
        // NEVER overwrite L1's identity CR3 while parked in L1; trigger VMCB TLB flush instead.
        Vmcb_->TlbControl = 1u;
        return;
    }
    SetVpU64(WHvX64RegisterCr3, GetPtMgr().GetCr3Gpa());
}

uint64_t WhpBackend::SanitizeCr4(uint64_t RequestedCr4) {
    uint64_t Cr4 = (RequestedCr4 | 0x20ULL) & ~RejectedCr4Mask_; // Always keep PAE=1 in long mode
    if (IsGuestStateInVmcb()) {
        return Cr4;
    }
    WHV_REGISTER_NAME Rn = WHvX64RegisterCr4;
    WHV_REGISTER_VALUE Rv{};
    Rv.Reg64 = Cr4;
    if (SUCCEEDED(Api_.SetVirtualProcessorRegisters(Part_, VpIndex_, &Rn, 1, &Rv))) {
        return Cr4;
    }
    // Dynamically strip any rejected feature bit on this hypervisor build.
    for (int Bit : { 23, 22, 21, 20, 18, 17, 16, 10, 9, 7, 6, 4, 3 }) {
        if ((Cr4 & (1ULL << Bit)) == 0) continue;
        const uint64_t Candidate = Cr4 & ~(1ULL << Bit);
        Rv.Reg64 = Candidate;
        if (SUCCEEDED(Api_.SetVirtualProcessorRegisters(Part_, VpIndex_, &Rn, 1, &Rv))) {
            RejectedCr4Mask_ |= (1ULL << Bit);
            return Candidate;
        }
    }
    return 0x20ULL;
}

void WhpBackend::ReadXmmRegsToState(GuestCpuState& Out) const {
    WHV_REGISTER_NAME Names[16];
    WHV_REGISTER_VALUE Vals[16]{};
    for (size_t I = 0; I < 16; ++I) Names[I] = MapXmmToWhp(I);
    if (GetVpRegs(Names, 16, Vals)) {
        for (size_t I = 0; I < 16; ++I) {
            std::memcpy(Out.Zmm[I].data(), &Vals[I].Reg128, 16);
        }
    }
}

void WhpBackend::WriteXmmRegsFromState(const GuestCpuState& State) {
    WHV_REGISTER_NAME Names[16];
    WHV_REGISTER_VALUE Vals[16]{};
    for (size_t I = 0; I < 16; ++I) {
        Names[I] = MapXmmToWhp(I);
        std::memcpy(&Vals[I].Reg128, State.Zmm[I].data(), 16);
    }
    SetVpRegs(Names, 16, Vals);
}

bool WhpBackend::ReadXsaveToState(GuestCpuState& Out) const {
    Out.RawXsave.clear();
    std::vector<uint8_t> Buf(4096, 0);
    UINT32 Written = 0;
    HRESULT Hr = E_FAIL;
    if (SupportsVpStateXsave_) {
        Hr = Api_.GetVirtualProcessorState(
            Part_, VpIndex_, WHvVirtualProcessorStateTypeXsaveState, Buf.data(), static_cast<UINT32>(Buf.size()), &Written);
        if (Hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && Written > Buf.size()) {
            Buf.assign(Written, 0);
            Hr = Api_.GetVirtualProcessorState(
                Part_, VpIndex_, WHvVirtualProcessorStateTypeXsaveState, Buf.data(), static_cast<UINT32>(Buf.size()), &Written);
        }
    } else if (SupportsLegacyXsave_) {
        Hr = Api_.GetVirtualProcessorXsaveState(Part_, VpIndex_, Buf.data(), static_cast<UINT32>(Buf.size()), &Written);
    }
    if (SUCCEEDED(Hr) && Written > 0) {
        Buf.resize(Written);
        if (Written >= 512) {
            std::memcpy(&Out.FpControlWord, Buf.data() + 0, 2);
            std::memcpy(&Out.FpStatusWord, Buf.data() + 2, 2);
            std::memcpy(&Out.MxCsr, Buf.data() + 24, 4);
        }
        Out.RawXsave = std::move(Buf);
        return true;
    }
    return false;
}

bool WhpBackend::WriteXsaveFromState(const GuestCpuState& State) {
    if (State.RawXsave.empty()) return false;
    HRESULT Hr = E_FAIL;
    if (SupportsVpStateXsave_) {
        Hr = Api_.SetVirtualProcessorState(
            Part_, VpIndex_, WHvVirtualProcessorStateTypeXsaveState,
            State.RawXsave.data(), static_cast<UINT32>(State.RawXsave.size()));
    } else if (SupportsLegacyXsave_) {
        Hr = Api_.SetVirtualProcessorXsaveState(
            Part_, VpIndex_, State.RawXsave.data(), static_cast<UINT32>(State.RawXsave.size()));
    }
    return SUCCEEDED(Hr);
}

bool WhpBackend::ExportState(GuestCpuState& Out) const {
    if (!Initialized_) return false;
    Out.ResetDefaults();

    static constexpr WHV_REGISTER_NAME kNames[] = {
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterRbp, WHvX64RegisterRsp,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterRip, WHvX64RegisterRflags,
        WHvX64RegisterCr0, WHvX64RegisterCr2, WHvX64RegisterCr4, WHvX64RegisterCr8,
        WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3,
        WHvX64RegisterDr6, WHvX64RegisterDr7,
        WHvX64RegisterCs,  WHvX64RegisterDs,  WHvX64RegisterEs,  WHvX64RegisterFs,
        WHvX64RegisterGs,  WHvX64RegisterSs,  WHvX64RegisterTr,  WHvX64RegisterLdtr,
        WHvX64RegisterGdtr, WHvX64RegisterIdtr,
        WHvX64RegisterEfer, WHvX64RegisterStar, WHvX64RegisterLstar, WHvX64RegisterCstar,
        WHvX64RegisterSfmask, WHvX64RegisterKernelGsBase, WHvX64RegisterApicBase,
        WHvX64RegisterPat, WHvX64RegisterTsc, WHvX64RegisterTscAux,
        WHvX64RegisterSysenterCs, WHvX64RegisterSysenterEsp, WHvX64RegisterSysenterEip,
        WHvX64RegisterXCr0,
    };
    constexpr uint32_t kCount = static_cast<uint32_t>(sizeof(kNames) / sizeof(kNames[0]));
    WHV_REGISTER_VALUE Vals[kCount]{};
    if (!GetVpRegs(kNames, kCount, Vals)) return false;

    uint32_t I = 0;
    for (size_t G = 0; G < 16; ++G) Out.Gpr[G] = Vals[I++].Reg64;
    Out.Rip = Vals[I++].Reg64;
    Out.Rflags = Vals[I++].Reg64;
    Out.Cr0 = Vals[I++].Reg64;
    Out.Cr2 = Vals[I++].Reg64;
    Out.Cr3 = LogicalCr3_;
    Out.Cr4 = Vals[I++].Reg64;
    Out.Cr8 = Vals[I++].Reg64;
    Out.Irql = static_cast<uint8_t>(Out.Cr8 & 0xFFu);
    Out.Dr[0] = Vals[I++].Reg64;
    Out.Dr[1] = Vals[I++].Reg64;
    Out.Dr[2] = Vals[I++].Reg64;
    Out.Dr[3] = Vals[I++].Reg64;
    Out.Dr[6] = Vals[I++].Reg64;
    Out.Dr[7] = Vals[I++].Reg64;
    CopySegFromWhp(Vals[I++].Segment, Out.Cs);
    CopySegFromWhp(Vals[I++].Segment, Out.Ds);
    CopySegFromWhp(Vals[I++].Segment, Out.Es);
    CopySegFromWhp(Vals[I++].Segment, Out.Fs);
    CopySegFromWhp(Vals[I++].Segment, Out.Gs);
    CopySegFromWhp(Vals[I++].Segment, Out.Ss);
    CopySegFromWhp(Vals[I++].Segment, Out.Tr);
    CopySegFromWhp(Vals[I++].Segment, Out.Ldtr);
    Out.FsBase = Out.Fs.Base;
    Out.GsBase = Out.Gs.Base;
    Out.Gdtr.Base = Vals[I].Table.Base; Out.Gdtr.Limit = Vals[I].Table.Limit; ++I;
    Out.Idtr.Base = Vals[I].Table.Base; Out.Idtr.Limit = Vals[I].Table.Limit; ++I;
    Out.Efer = Vals[I++].Reg64;
    Out.Star = Vals[I++].Reg64;
    Out.Lstar = Vals[I++].Reg64;
    Out.Cstar = Vals[I++].Reg64;
    Out.Sfmask = Vals[I++].Reg64;
    Out.KernelGsBase = Vals[I++].Reg64;
    Out.ApicBase = Vals[I++].Reg64;
    Out.Pat = Vals[I++].Reg64;
    Out.Tsc = Vals[I++].Reg64;
    Out.TscAux = Vals[I++].Reg64;
    Out.SysenterCs = Vals[I++].Reg64;
    Out.SysenterEsp = Vals[I++].Reg64;
    Out.SysenterEip = Vals[I++].Reg64;
    Out.Xcr0 = Vals[I++].Reg64;

    if (IsGuestStateInVmcb()) {
        Out.Gpr[0] = Vmcb_->Rax;
        Out.Gpr[7] = Vmcb_->Rsp;
        Out.Rip = Vmcb_->Rip;
        Out.Rflags = Vmcb_->Rflags;
        Out.Cr0 = Vmcb_->Cr0;
        Out.Cr2 = Vmcb_->Cr2;
        Out.Cr4 = Vmcb_->Cr4;
        Out.Cr8 = Vmcb_->VTpr & 0x0Fu;
        Out.Irql = static_cast<uint8_t>(Out.Cr8);
        Out.Dr[6] = Vmcb_->Dr6;
        Out.Dr[7] = Vmcb_->Dr7;
        CopySegFromVmcb(Vmcb_->Cs, Out.Cs);
        CopySegFromVmcb(Vmcb_->Ds, Out.Ds);
        CopySegFromVmcb(Vmcb_->Es, Out.Es);
        CopySegFromVmcb(Vmcb_->Ss, Out.Ss);
        Out.Gdtr.Base = Vmcb_->Gdtr.Base;
        Out.Gdtr.Limit = static_cast<uint16_t>(Vmcb_->Gdtr.Limit);
        Out.Idtr.Base = Vmcb_->Idtr.Base;
        Out.Idtr.Limit = static_cast<uint16_t>(Vmcb_->Idtr.Limit);
        Out.Efer = Vmcb_->Efer;
    }
    if (NestedSvmActive_) {
        Out.Efer &= ~kSvmEferSvmeBit;
        Out.Cr0 = LogicalCr0_;
        Out.Cr4 = LogicalCr4_;
    }
    if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
        Out.Dr[0] = GuestDr_[0];
        Out.Dr[1] = GuestDr_[1];
        Out.Dr[2] = GuestDr_[2];
        Out.Dr[3] = GuestDr_[3];
        Out.Dr[6] = GuestDr_[6];
        Out.Dr[7] = GuestDr_[7];
    }

    ReadXsaveToState(Out);
    ReadXmmRegsToState(Out);
    return true;
}

void WhpBackend::SetGuestDr(uint8_t Idx, uint64_t Val) {
    const uint8_t D = Idx & 7u;
    if (D == 6u) {
        GuestDr_[6] = (Val & 0xFFFFFFFFULL) | 0xFFFF0FF0ULL;
        if (Initialized_) {
            SetGuestU64(WHvX64RegisterDr6, GuestDr_[6]);
        }
        return;
    }
    if (D == 7u) {
        GuestDr_[7] = (Val & 0xFFFFFFFFULL) | 0x400ULL;
        ApplyEffectiveDebugRegs();
        return;
    }
    if (D < 4u) {
        GuestDr_[D] = Val;
        ApplyEffectiveDebugRegs();
    }
}

void WhpBackend::ApplyEffectiveDebugRegs() {
    if (!Initialized_) return;
    uint64_t EffDr[4] = { GuestDr_[0], GuestDr_[1], GuestDr_[2], GuestDr_[3] };
    uint64_t EffDr7 = (GuestDr_[7] & 0xFFFFFFFFULL) | 0x400ULL;
    for (uint32_t I = 0; I < 4u; ++I) {
        if (HostDrSlots_[I].Active) {
            EffDr[I] = HostDrSlots_[I].Va;
            EffDr7 &= ~(0x3ULL << (I * 2u));
            EffDr7 &= ~(0xFULL << (16u + I * 4u));
            EffDr7 |= (1ULL << (I * 2u)); // L_i=1, RW_i=00 (exec), LEN_i=00 (1 byte)
        }
    }
    if (IsGuestStateInVmcb() && Vmcb_) {
        Vmcb_->Dr7 = EffDr7;
        WHV_REGISTER_NAME Names[4] = {
            WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3
        };
        WHV_REGISTER_VALUE Vals[4]{};
        for (int I = 0; I < 4; ++I) Vals[I].Reg64 = EffDr[I];
        SetVpRegs(Names, 4, Vals);
    } else {
        WHV_REGISTER_NAME Names[5] = {
            WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3, WHvX64RegisterDr7
        };
        WHV_REGISTER_VALUE Vals[5]{};
        for (int I = 0; I < 4; ++I) Vals[I].Reg64 = EffDr[I];
        Vals[4].Reg64 = EffDr7;
        SetVpRegs(Names, 5, Vals);
    }
}

bool WhpBackend::MatchHostDrSlot(uint64_t Rip, uint64_t Dr6, HostDrSlot& OutSlot) const noexcept {
    if (HostDrActiveMask_ == 0u) return false;
    const uint8_t Fired = static_cast<uint8_t>(Dr6 & 0xFULL) & HostDrActiveMask_;
    for (uint32_t I = 0; I < 4u; ++I) {
        if ((Fired & (1u << I)) != 0u && HostDrSlots_[I].Active && HostDrSlots_[I].Va == Rip) {
            OutSlot = HostDrSlots_[I];
            return true;
        }
    }
    return false;
}

bool WhpBackend::ImportState(const GuestCpuState& State) {
    if (!Initialized_) return false;
    LogicalCr3_ = State.Cr3 ? State.Cr3 : 0x1AD002ULL;
    LogicalCr0_ = State.Cr0 ? (State.Cr0 | 0x80000001ULL) : 0x80050033ULL;
    LogicalCr4_ = State.Cr4 ? State.Cr4 : 0x000406F8ULL;
    GuestDr_[0] = State.Dr[0];
    GuestDr_[1] = State.Dr[1];
    GuestDr_[2] = State.Dr[2];
    GuestDr_[3] = State.Dr[3];
    GuestDr_[6] = State.Dr[6] ? ((State.Dr[6] & 0xFFFFFFFFULL) | 0xFFFF0FF0ULL) : 0xFFFF0FF0ULL;
    GuestDr_[7] = State.Dr[7] ? ((State.Dr[7] & 0xFFFFFFFFULL) | 0x400ULL) : 0x400ULL;
    const uint64_t SafeCr4 = SanitizeCr4(LogicalCr4_);
    const bool LoadViaVmcb = NestedSvmActive_ && !QueryVpInNestedL2();
    const uint64_t EffEfer = NestedSvmActive_
        ? ((State.Efer ? State.Efer : 0xD01ULL) | kSvmBaseEferMask)
        : ((State.Efer ? State.Efer : 0xD01ULL) | 0xD01ULL);

    if (LoadViaVmcb && Vmcb_) {
        Vmcb_->InterceptCr = kSvmDefaultInterceptCr;
        Vmcb_->InterceptDr = kSvmDefaultInterceptDr;
        Vmcb_->InterceptExceptions = 0u;
        Vmcb_->InterceptMisc1 = kSvmDefaultInterceptMisc1;
        Vmcb_->InterceptMisc2 = kSvmDefaultInterceptMisc2;
        Vmcb_->MsrpmBasePa = kWhpNestedSvmBaseGpa + kWhpNestedMsrpmOffset;
        Vmcb_->GuestAsid = 1u;
        Vmcb_->TlbControl = 1u;
        auto& SharedNpt = WhpSharedPartition::Instance();
        if (SharedNpt.IsNestedNptActive()) {
            Vmcb_->NpEnable = 1ULL;
            Vmcb_->NCr3 = SharedNpt.GetNestedNpt().GetNCr3Gpa();
        } else {
            Vmcb_->NpEnable = 0ULL;
            Vmcb_->NCr3 = 0ULL;
        }
        Vmcb_->VmcbClean = 0u;
        Vmcb_->Rax = State.Gpr[0];
        Vmcb_->Rsp = State.Gpr[7];
        Vmcb_->Rip = State.Rip;
        Vmcb_->Rflags = State.Rflags | 0x2ULL;
        Vmcb_->Cr0 = State.Cr0 ? (State.Cr0 | 0x80010001ULL) : 0x80050033ULL;
        Vmcb_->Cr2 = State.Cr2;
        Vmcb_->Cr3 = GetPtMgr().GetCr3Gpa();
        Vmcb_->Cr4 = SafeCr4;
        Vmcb_->VTpr = static_cast<uint8_t>(State.Cr8 & 0x0Fu);
        LastSyncedCr8_ = Vmcb_->VTpr;
        Vmcb_->Dr6 = State.Dr[6] ? State.Dr[6] : 0xFFFF0FF0ULL;
        Vmcb_->Dr7 = State.Dr[7] ? State.Dr[7] : 0x400ULL;
        CopySegToVmcb(State.Cs, Vmcb_->Cs, 0x10, 0x209B, 0xFFFFF, 0);
        CopySegToVmcb(State.Ss, Vmcb_->Ss, 0x18, 0x0093, 0xFFFFF, 0);
        CopySegToVmcb(State.Ds, Vmcb_->Ds, 0x2B, 0xC093, 0xFFFFFFFF, 0);
        CopySegToVmcb(State.Es, Vmcb_->Es, 0x2B, 0xC093, 0xFFFFFFFF, 0);
        Vmcb_->Gdtr.Selector = 0;
        Vmcb_->Gdtr.Attrib = 0;
        Vmcb_->Gdtr.Base = State.Gdtr.Base ? State.Gdtr.Base : GDT_BASE_UC;
        Vmcb_->Gdtr.Limit = State.Gdtr.Limit ? State.Gdtr.Limit : 0x3FFu;
        Vmcb_->Idtr.Selector = 0;
        Vmcb_->Idtr.Attrib = 0;
        Vmcb_->Idtr.Base = State.Idtr.Base ? State.Idtr.Base : IDT_BASE_UC;
        Vmcb_->Idtr.Limit = State.Idtr.Limit ? State.Idtr.Limit : 0xFFFu;
        Vmcb_->Cpl = 0u;
        Vmcb_->Efer = EffEfer;
        Vmcb_->GPat = State.Pat ? State.Pat : 0x0007040600070406ULL;
    }

    std::vector<WHV_REGISTER_NAME> Names;
    std::vector<WHV_REGISTER_VALUE> Vals;
    Names.reserve(56);
    Vals.reserve(56);
    auto PushU64 = [&](WHV_REGISTER_NAME N, uint64_t V) {
        Names.push_back(N);
        WHV_REGISTER_VALUE Rv{}; Rv.Reg64 = V; Vals.push_back(Rv);
    };
    auto PushSeg = [&](WHV_REGISTER_NAME N, const SegmentReg& S, uint16_t DefSel, uint16_t DefAttr, uint32_t DefLim, uint64_t DefBase) {
        Names.push_back(N);
        WHV_REGISTER_VALUE Rv{};
        CopySegToWhp(S, Rv.Segment, DefSel, DefAttr, DefLim, DefBase);
        Vals.push_back(Rv);
    };

    for (size_t G = 0; G < 16; ++G) {
        if (LoadViaVmcb && (G == 0 || G == 7)) continue;
        PushU64(MapGprToWhp(G), State.Gpr[G]);
    }
    if (!LoadViaVmcb) {
        PushU64(WHvX64RegisterRip, State.Rip);
        PushU64(WHvX64RegisterRflags, State.Rflags | 0x2ULL);
        PushU64(WHvX64RegisterCr0, State.Cr0 ? (State.Cr0 | 0x80010001ULL) : 0x80050033ULL);
        PushU64(WHvX64RegisterCr2, State.Cr2);
        PushU64(WHvX64RegisterCr3, GetPtMgr().GetCr3Gpa());
        PushU64(WHvX64RegisterCr4, SafeCr4);
        PushU64(WHvX64RegisterDr6, State.Dr[6] ? State.Dr[6] : 0xFFFF0FF0ULL);
        PushU64(WHvX64RegisterDr7, State.Dr[7] ? State.Dr[7] : 0x400ULL);
        PushSeg(WHvX64RegisterCs, State.Cs, 0x10, 0x209B, 0xFFFFF, 0);
        PushSeg(WHvX64RegisterSs, State.Ss, 0x18, 0x0093, 0xFFFFF, 0);
        PushSeg(WHvX64RegisterDs, State.Ds, 0x2B, 0xC093, 0xFFFFFFFF, 0);
        PushSeg(WHvX64RegisterEs, State.Es, 0x2B, 0xC093, 0xFFFFFFFF, 0);
        {
            WHV_REGISTER_VALUE Gdtr{};
            Gdtr.Table.Base = State.Gdtr.Base ? State.Gdtr.Base : GDT_BASE_UC;
            Gdtr.Table.Limit = State.Gdtr.Limit ? State.Gdtr.Limit : 0x3FF;
            Names.push_back(WHvX64RegisterGdtr);
            Vals.push_back(Gdtr);
            WHV_REGISTER_VALUE Idtr{};
            Idtr.Table.Base = State.Idtr.Base ? State.Idtr.Base : IDT_BASE_UC;
            Idtr.Table.Limit = State.Idtr.Limit ? State.Idtr.Limit : 0xFFF;
            Names.push_back(WHvX64RegisterIdtr);
            Vals.push_back(Idtr);
        }
        PushU64(WHvX64RegisterEfer, EffEfer);
    } else {
        PushU64(WHvX64RegisterRip, L1LoopRip_);
    }
    if (!NestedSvmActive_) {
        PushU64(WHvX64RegisterCr8, State.Cr8);
    }
    if (HostDrActiveMask_ == 0u) {
        PushU64(WHvX64RegisterDr0, State.Dr[0]);
        PushU64(WHvX64RegisterDr1, State.Dr[1]);
        PushU64(WHvX64RegisterDr2, State.Dr[2]);
        PushU64(WHvX64RegisterDr3, State.Dr[3]);
    }
    {
        SegmentReg Fs = State.Fs; Fs.Base = State.FsBase ? State.FsBase : State.Fs.Base;
        SegmentReg Gs = State.Gs; Gs.Base = State.GsBase ? State.GsBase : (State.Gs.Base ? State.Gs.Base : KPCR_BASE_UC);
        PushSeg(WHvX64RegisterFs, Fs, 0x53, 0xC093, 0xFFFFFFFF, 0);
        PushSeg(WHvX64RegisterGs, Gs, 0x2B, 0xC093, 0xFFFFFFFF, KPCR_BASE_UC);
    }
    PushSeg(WHvX64RegisterTr, State.Tr, 0x40, 0x008B, 0x67, GDT_BASE_UC + 0x200);
    {
        WHV_REGISTER_VALUE Ldtr{};
        Ldtr.Segment.Selector = 0;
        Ldtr.Segment.Attributes = 0;
        Ldtr.Segment.Limit = 0;
        Ldtr.Segment.Base = 0;
        Names.push_back(WHvX64RegisterLdtr);
        Vals.push_back(Ldtr);
    }
    PushU64(WHvX64RegisterStar, State.Star);
    PushU64(WHvX64RegisterLstar, State.Lstar);
    PushU64(WHvX64RegisterCstar, State.Cstar);
    PushU64(WHvX64RegisterSfmask, State.Sfmask);
    PushU64(WHvX64RegisterKernelGsBase, State.KernelGsBase);
    PushU64(WHvX64RegisterPat, State.Pat ? State.Pat : 0x0007040600070406ULL);
    PushU64(WHvX64RegisterTscAux, State.TscAux);
    PushU64(WHvX64RegisterSysenterCs, State.SysenterCs);
    PushU64(WHvX64RegisterSysenterEsp, State.SysenterEsp);
    PushU64(WHvX64RegisterSysenterEip, State.SysenterEip);

    if (!SetVpRegs(Names.data(), static_cast<uint32_t>(Names.size()), Vals.data())) {
        Logger::Log("{RED}[WHP] ImportState SetVpRegs failed{RESET}\n");
        return false;
    }

    {
        const uint64_t BaseXcr0 = State.Xcr0 ? State.Xcr0 : 0x3ULL;
        uint64_t EffXcr0 = BaseXcr0;
        WHV_PROCESSOR_XSAVE_FEATURES XsaveCaps{};
        XsaveCaps.AsUINT64 = WhpDynLoad::Probe().XsaveFeatures;
        if (XsaveCaps.AvxSupport) {
            EffXcr0 |= 0x4ULL; // Enable XCR0.AVX so native VEX/vzeroupper execute on WHP hardware without #UD
        }
        if (!SetVpU64(WHvX64RegisterXCr0, EffXcr0) && EffXcr0 != BaseXcr0) {
            SetVpU64(WHvX64RegisterXCr0, BaseXcr0);
        }
    }
    if (!State.RawXsave.empty()) {
        WriteXsaveFromState(State);
    } else {
        WHV_REGISTER_NAME MxName = WHvX64RegisterXmmControlStatus;
        WHV_REGISTER_VALUE MxVal{};
        if (GetVpRegs(&MxName, 1, &MxVal)) {
            if (MxVal.XmmControlStatus.XmmStatusControlMask != 0) {
                CachedMxCsrMask_ = MxVal.XmmControlStatus.XmmStatusControlMask;
            }
            MxVal.XmmControlStatus.XmmStatusControl = State.MxCsr;
            MxVal.XmmControlStatus.XmmStatusControlMask = CachedMxCsrMask_;
            SetVpRegs(&MxName, 1, &MxVal);
        }
    }
    WriteXmmRegsFromState(State);
    if (HostDrActiveMask_ != 0u) {
        ApplyEffectiveDebugRegs();
    }
    if (NestedSvmActive_ && !LoadViaVmcb && Vmcb_) {
        uint64_t CurCr8 = 0;
        GetVpU64(WHvX64RegisterCr8, CurCr8);
        const uint8_t WantCr8 = static_cast<uint8_t>(State.Cr8 & 0x0Fu);
        if (WantCr8 != (CurCr8 & 0x0Fu)) {
            if (!BounceL2ToL1ForVmcbReload(State.Rip)) {
                Logger::Log("{RED}[WHP-SVM] ImportState BounceL2ToL1 for CR8 failed{RESET}\n");
                return false;
            }
            Vmcb_->VTpr = WantCr8;
        }
        LastSyncedCr8_ = WantCr8;
    }
    return true;
}

bool WhpBackend::SyncCoreRegsToShadow(uint64_t OverrideRip) const {
    if (!ShadowUc_) return false;
    static constexpr WHV_REGISTER_NAME kNames[] = {
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterRbp, WHvX64RegisterRsp,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterCr8,
        WHvX64RegisterGs,  WHvX64RegisterFs,  WHvX64RegisterCs,
    };
    constexpr uint32_t kCount = static_cast<uint32_t>(sizeof(kNames) / sizeof(kNames[0]));
    WHV_REGISTER_VALUE Vals[kCount]{};
    if (!GetVpRegs(kNames, kCount, Vals)) return false;

    for (size_t I = 0; I < 16; ++I) {
        uint64_t V = Vals[I].Reg64;
        uc_reg_write(ShadowUc_, MapGprToUc(I), &V);
    }
    const bool UseVmcb = IsGuestStateInVmcb();
    uint64_t Rip = OverrideRip ? OverrideRip : (UseVmcb ? Vmcb_->Rip : Vals[16].Reg64);
    uint64_t Rflags = UseVmcb ? Vmcb_->Rflags : Vals[17].Reg64;
    uint64_t Cr8 = UseVmcb ? (Vmcb_->VTpr & 0x0Fu) : Vals[18].Reg64;
    LastSyncedCr8_ = static_cast<uint8_t>(Cr8 & 0x0Fu);
    uint64_t GsBase = Vals[19].Segment.Base;
    uint64_t FsBase = Vals[20].Segment.Base;
    uint16_t CsSel = UseVmcb ? Vmcb_->Cs.Selector : Vals[21].Segment.Selector;
    if (UseVmcb) {
        uint64_t Rax = Vmcb_->Rax;
        uint64_t Rsp = Vmcb_->Rsp;
        uc_reg_write(ShadowUc_, UC_X86_REG_RAX, &Rax);
        uc_reg_write(ShadowUc_, UC_X86_REG_RSP, &Rsp);
    }
    uc_reg_write(ShadowUc_, UC_X86_REG_RIP, &Rip);
    uc_reg_write(ShadowUc_, UC_X86_REG_RFLAGS, &Rflags);
    uc_reg_write(ShadowUc_, UC_X86_REG_CR8, &Cr8);
    uc_reg_write(ShadowUc_, UC_X86_REG_GS_BASE, &GsBase);
    uc_reg_write(ShadowUc_, UC_X86_REG_FS_BASE, &FsBase);
    uc_reg_write(ShadowUc_, UC_X86_REG_CS, &CsSel);
    UnicornEmu::SetEngineIrql(ShadowUc_, static_cast<uint8_t>(Cr8 & 0xFFu));
    return true;
}

bool WhpBackend::SyncCoreRegsFromShadow(bool SyncRip) {
    if (!ShadowUc_) return false;
    const bool UseVmcb = IsGuestStateInVmcb();
    WHV_REGISTER_NAME Names[20];
    WHV_REGISTER_VALUE Vals[20]{};
    uint32_t N = 0;
    for (size_t I = 0; I < 16; ++I) {
        uint64_t V = 0;
        uc_reg_read(ShadowUc_, MapGprToUc(I), &V);
        if (UseVmcb && I == 0) { Vmcb_->Rax = V; continue; }
        if (UseVmcb && I == 7) { Vmcb_->Rsp = V; continue; }
        Names[N] = MapGprToWhp(I);
        Vals[N].Reg64 = V;
        ++N;
    }
    if (SyncRip) {
        uint64_t Rip = 0;
        uc_reg_read(ShadowUc_, UC_X86_REG_RIP, &Rip);
        if (UseVmcb) {
            Vmcb_->Rip = Rip;
        } else {
            Names[N] = WHvX64RegisterRip;
            Vals[N].Reg64 = Rip;
            ++N;
        }
    }
    uint64_t Rflags = 0, Cr8 = 0;
    uc_reg_read(ShadowUc_, UC_X86_REG_RFLAGS, &Rflags);
    uc_reg_read(ShadowUc_, UC_X86_REG_CR8, &Cr8);
    const uint8_t NewCr8 = static_cast<uint8_t>(Cr8 & 0x0Fu);
    uint64_t BounceRip = 0;
    bool NeedCr8Bounce = false;
    if (UseVmcb) {
        Vmcb_->Rflags = Rflags | 0x2ULL;
        Vmcb_->VTpr = NewCr8;
        LastSyncedCr8_ = NewCr8;
    } else {
        Names[N] = WHvX64RegisterRflags; Vals[N].Reg64 = Rflags | 0x2ULL; ++N;
        if (NestedSvmActive_) {
            if (Vmcb_ && NewCr8 != LastSyncedCr8_) {
                if (SyncRip) {
                    uc_reg_read(ShadowUc_, UC_X86_REG_RIP, &BounceRip);
                } else {
                    GetVpU64(WHvX64RegisterRip, BounceRip);
                }
                NeedCr8Bounce = true;
            }
        } else {
            Names[N] = WHvX64RegisterCr8; Vals[N].Reg64 = Cr8; ++N;
        }
    }
    if (N > 0 && !SetVpRegs(Names, N, Vals)) return false;
    if (NeedCr8Bounce) {
        if (!BounceL2ToL1ForVmcbReload(BounceRip)) return false;
        Vmcb_->VTpr = NewCr8;
        LastSyncedCr8_ = NewCr8;
    }
    return true;
}

bool WhpBackend::SyncFullStateToShadow(uint64_t OverrideRip) const {
    if (!ShadowUc_) return false;
    static constexpr WHV_REGISTER_NAME kFullNames[45] = {
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
        WHvX64RegisterRsi, WHvX64RegisterRdi, WHvX64RegisterRbp, WHvX64RegisterRsp,
        WHvX64RegisterR8,  WHvX64RegisterR9,  WHvX64RegisterR10, WHvX64RegisterR11,
        WHvX64RegisterR12, WHvX64RegisterR13, WHvX64RegisterR14, WHvX64RegisterR15,
        WHvX64RegisterRip, WHvX64RegisterRflags, WHvX64RegisterCr8,
        WHvX64RegisterGs,  WHvX64RegisterFs,  WHvX64RegisterCs,
        WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3,
        WHvX64RegisterDr6, WHvX64RegisterDr7, WHvX64RegisterXmmControlStatus,
        WHvX64RegisterXmm0,  WHvX64RegisterXmm1,  WHvX64RegisterXmm2,  WHvX64RegisterXmm3,
        WHvX64RegisterXmm4,  WHvX64RegisterXmm5,  WHvX64RegisterXmm6,  WHvX64RegisterXmm7,
        WHvX64RegisterXmm8,  WHvX64RegisterXmm9,  WHvX64RegisterXmm10, WHvX64RegisterXmm11,
        WHvX64RegisterXmm12, WHvX64RegisterXmm13, WHvX64RegisterXmm14, WHvX64RegisterXmm15,
    };
    static constexpr int kDrUcIds[6] = {
        UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
        UC_X86_REG_DR6, UC_X86_REG_DR7,
    };
    WHV_REGISTER_VALUE Vals[45]{};
    if (!GetVpRegs(kFullNames, 45, Vals)) return false;

    for (size_t I = 0; I < 16; ++I) {
        uint64_t V = Vals[I].Reg64;
        uc_reg_write(ShadowUc_, MapGprToUc(I), &V);
    }
    const bool UseVmcb = IsGuestStateInVmcb();
    uint64_t Rip = OverrideRip ? OverrideRip : (UseVmcb ? Vmcb_->Rip : Vals[16].Reg64);
    uint64_t Rflags = UseVmcb ? Vmcb_->Rflags : Vals[17].Reg64;
    uint64_t Cr8 = UseVmcb ? (Vmcb_->VTpr & 0x0Fu) : Vals[18].Reg64;
    LastSyncedCr8_ = static_cast<uint8_t>(Cr8 & 0x0Fu);
    uint64_t GsBase = Vals[19].Segment.Base;
    uint64_t FsBase = Vals[20].Segment.Base;
    uint16_t CsSel = UseVmcb ? Vmcb_->Cs.Selector : Vals[21].Segment.Selector;
    if (UseVmcb) {
        uint64_t Rax = Vmcb_->Rax;
        uint64_t Rsp = Vmcb_->Rsp;
        uc_reg_write(ShadowUc_, UC_X86_REG_RAX, &Rax);
        uc_reg_write(ShadowUc_, UC_X86_REG_RSP, &Rsp);
    }
    uc_reg_write(ShadowUc_, UC_X86_REG_RIP, &Rip);
    uc_reg_write(ShadowUc_, UC_X86_REG_RFLAGS, &Rflags);
    uc_reg_write(ShadowUc_, UC_X86_REG_CR8, &Cr8);
    uc_reg_write(ShadowUc_, UC_X86_REG_GS_BASE, &GsBase);
    uc_reg_write(ShadowUc_, UC_X86_REG_FS_BASE, &FsBase);
    uc_reg_write(ShadowUc_, UC_X86_REG_CS, &CsSel);
    UnicornEmu::SetEngineIrql(ShadowUc_, static_cast<uint8_t>(Cr8 & 0xFFu));

    for (size_t I = 0; I < 6; ++I) {
        uint64_t V = Vals[22 + I].Reg64;
        if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
            static constexpr uint8_t kGuestDrMap[6] = { 0, 1, 2, 3, 6, 7 };
            V = GuestDr_[kGuestDrMap[I]];
        } else if (UseVmcb && I == 4) {
            V = Vmcb_->Dr6;
        } else if (UseVmcb && I == 5) {
            V = Vmcb_->Dr7;
        }
        uc_reg_write(ShadowUc_, kDrUcIds[I], &V);
    }
    uint32_t MxCsr = Vals[28].XmmControlStatus.XmmStatusControl;
    uc_reg_write(ShadowUc_, UC_X86_REG_MXCSR, &MxCsr);
    for (size_t I = 0; I < 16; ++I) {
        uc_reg_write(ShadowUc_, UC_X86_REG_XMM0 + static_cast<int>(I), &Vals[29 + I].Reg128);
    }
    return true;
}

bool WhpBackend::SyncFullStateFromShadow(bool SyncRip) {
    if (!ShadowUc_) return false;
    const bool UseVmcb = IsGuestStateInVmcb();
    static constexpr WHV_REGISTER_NAME kDrNames[6] = {
        WHvX64RegisterDr0, WHvX64RegisterDr1, WHvX64RegisterDr2, WHvX64RegisterDr3,
        WHvX64RegisterDr6, WHvX64RegisterDr7,
    };
    static constexpr int kDrUcIds[6] = {
        UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
        UC_X86_REG_DR6, UC_X86_REG_DR7,
    };
    WHV_REGISTER_NAME Names[42];
    WHV_REGISTER_VALUE Vals[42]{};
    uint32_t N = 0;
    for (size_t I = 0; I < 16; ++I) {
        uint64_t V = 0;
        uc_reg_read(ShadowUc_, MapGprToUc(I), &V);
        if (UseVmcb && I == 0) { Vmcb_->Rax = V; continue; }
        if (UseVmcb && I == 7) { Vmcb_->Rsp = V; continue; }
        Names[N] = MapGprToWhp(I);
        Vals[N].Reg64 = V;
        ++N;
    }
    if (SyncRip) {
        uint64_t Rip = 0;
        uc_reg_read(ShadowUc_, UC_X86_REG_RIP, &Rip);
        if (UseVmcb) {
            Vmcb_->Rip = Rip;
        } else {
            Names[N] = WHvX64RegisterRip;
            Vals[N].Reg64 = Rip;
            ++N;
        }
    }
    uint64_t Rflags = 0, Cr8 = 0;
    uc_reg_read(ShadowUc_, UC_X86_REG_RFLAGS, &Rflags);
    uc_reg_read(ShadowUc_, UC_X86_REG_CR8, &Cr8);
    const uint8_t NewCr8 = static_cast<uint8_t>(Cr8 & 0x0Fu);
    uint64_t BounceRip = 0;
    bool NeedCr8Bounce = false;
    if (UseVmcb) {
        Vmcb_->Rflags = Rflags | 0x2ULL;
        Vmcb_->VTpr = NewCr8;
        LastSyncedCr8_ = NewCr8;
    } else {
        Names[N] = WHvX64RegisterRflags; Vals[N].Reg64 = Rflags | 0x2ULL; ++N;
        if (NestedSvmActive_) {
            if (Vmcb_ && NewCr8 != LastSyncedCr8_) {
                if (SyncRip) {
                    uc_reg_read(ShadowUc_, UC_X86_REG_RIP, &BounceRip);
                } else {
                    GetVpU64(WHvX64RegisterRip, BounceRip);
                }
                NeedCr8Bounce = true;
            }
        } else {
            Names[N] = WHvX64RegisterCr8; Vals[N].Reg64 = Cr8; ++N;
        }
    }
    for (size_t I = 0; I < 6; ++I) {
        uint64_t V = 0;
        uc_reg_read(ShadowUc_, kDrUcIds[I], &V);
        if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
            static constexpr uint8_t kGuestDrMap[6] = { 0, 1, 2, 3, 6, 7 };
            const uint8_t D = kGuestDrMap[I];
            if (D == 6u) GuestDr_[6] = (V & 0xFFFFFFFFULL) | 0xFFFF0FF0ULL;
            else if (D == 7u) GuestDr_[7] = (V & 0xFFFFFFFFULL) | 0x400ULL;
            else GuestDr_[D] = V;
            if (D == 6u && UseVmcb) Vmcb_->Dr6 = GuestDr_[6];
            else if (D == 6u) { Names[N] = kDrNames[I]; Vals[N].Reg64 = GuestDr_[6]; ++N; }
            continue;
        }
        if (UseVmcb && I == 4) { Vmcb_->Dr6 = V; continue; }
        if (UseVmcb && I == 5) { Vmcb_->Dr7 = V; continue; }
        Names[N] = kDrNames[I];
        Vals[N].Reg64 = V;
        ++N;
    }
    uint32_t MxCsr = 0x1F80u;
    uc_reg_read(ShadowUc_, UC_X86_REG_MXCSR, &MxCsr);
    Names[N] = WHvX64RegisterXmmControlStatus;
    Vals[N].XmmControlStatus.XmmStatusControl = MxCsr;
    Vals[N].XmmControlStatus.XmmStatusControlMask = CachedMxCsrMask_ ? CachedMxCsrMask_ : 0xFFFFu;
    ++N;
    for (size_t I = 0; I < 16; ++I) {
        Names[N] = MapXmmToWhp(I);
        uc_reg_read(ShadowUc_, UC_X86_REG_XMM0 + static_cast<int>(I), &Vals[N].Reg128);
        ++N;
    }
    if (N > 0 && !SetVpRegs(Names, N, Vals)) return false;
    if (NeedCr8Bounce) {
        if (!BounceL2ToL1ForVmcbReload(BounceRip)) return false;
        Vmcb_->VTpr = NewCr8;
        LastSyncedCr8_ = NewCr8;
    }
    if (NestedSvmActive_ || HostDrActiveMask_ != 0u) {
        ApplyEffectiveDebugRegs();
    }
    return true;
}

} // namespace KevlarBackend
