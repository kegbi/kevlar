#pragma once

#include "core/exec/cpu_backend.h"
#include "core/exec/whp_dynload.h"
#include "core/exec/whp_nested_svm.h"
#include "core/exec/whp_page_tables.h"
#include "core/exec/whp_partition.h"

#include <atomic>
#include <cstdint>
#include <string>

struct uc_struct;
typedef struct uc_struct uc_engine;

namespace KevlarBackend {

class WhpBackend final : public ICpuBackend {
public:
    explicit WhpBackend(uc_engine* ShadowUc, bool AllowUnicornFallback = true, bool PreferVp0 = true);
    ~WhpBackend() override;

    WhpBackend(const WhpBackend&) = delete;
    WhpBackend& operator=(const WhpBackend&) = delete;

    bool Initialize();
    void Shutdown();
    bool IsInitialized() const noexcept { return Initialized_; }

    const char* Name() const noexcept override { return "whp"; }
    bool ReadReg(CpuReg Reg, uint64_t& OutVal) const override;
    bool WriteReg(CpuReg Reg, uint64_t Val) override;
    bool ReadGprs(std::array<uint64_t, 16>& Out) const override;
    bool WriteGprs(const std::array<uint64_t, 16>& In) override;
    bool ReadMem(uint64_t GuestVa, void* OutBuf, size_t Size) const override;
    bool ReadU64Fast(uint64_t GuestVa, uint64_t& OutVal) const;
    bool WriteMem(uint64_t GuestVa, const void* InBuf, size_t Size) override;
    bool MapHostMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot, void* HostPtr) override;
    bool UnmapMemory(uint64_t GuestAddr, uint64_t Size) override;
    bool ProtectMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot) override;
    RunSliceResult RunSlice(uint64_t StartRip, uint64_t UntilRip, uint64_t TimeoutUs, size_t MaxInsns) override;
    void Stop() override;
    void FlushTlb() override;
    bool ExportState(GuestCpuState& Out) const override;
    bool ImportState(const GuestCpuState& State) override;
    void* NativeHandle() const noexcept override { return Part_; }

    // WHP-specific helpers for WhpExitDispatch and replay reset.
    const WhpDynLoad::WhpApi& GetApi() const noexcept { return Api_; }
    WHV_PARTITION_HANDLE GetPartition() const noexcept { return Part_; }
    uint32_t GetVpIndex() const noexcept { return VpIndex_; }
    DWORD GetOwnerOsTid() const noexcept { return OwnerOsTid_; }
    uc_engine* GetShadowUc() const noexcept { return ShadowUc_; }
    WhpGpaPageTableManager& GetPtMgr() noexcept { return WhpSharedPartition::Instance().GetPtMgr(); }
    const WhpGpaPageTableManager& GetPtMgr() const noexcept { return WhpSharedPartition::Instance().GetPtMgr(); }
    bool UseHwDirtyTracking() const noexcept { return UseHwDirtyTracking_; }
    bool EnableRxDirtyFallback() const noexcept { return EnableRxDirtyFallback_; }
    bool AllowUnicornFallback() const noexcept { return AllowUnicornFallback_; }
    void SetExternalStopFlag(const std::atomic<bool>* Flag) noexcept { ExternalStopFlag_ = Flag; }
    bool IsStopRequested() const noexcept {
        return StopRequested_.load(std::memory_order_acquire) ||
               (ExternalStopFlag_ && ExternalStopFlag_->load(std::memory_order_acquire));
    }
    const std::string& LastSwitchReason() const noexcept { return LastSwitchReason_; }
    void SetLastSwitchReason(const char* Reason) { LastSwitchReason_ = Reason ? Reason : ""; }
    const std::string& LastInitError() const noexcept { return LastInitError_; }

    bool SyncRegions();
    bool SyncTlbEpochIfNeeded();
    uint64_t GetLogicalCr3() const noexcept { return LogicalCr3_; }
    void SetLogicalCr3(uint64_t Cr3) noexcept { LogicalCr3_ = Cr3; }
    uint64_t GetLogicalCr0() const noexcept { return LogicalCr0_; }
    void SetLogicalCr0(uint64_t Cr0) noexcept { LogicalCr0_ = Cr0; }
    uint64_t GetLogicalCr4() const noexcept { return LogicalCr4_; }
    void SetLogicalCr4(uint64_t Cr4) noexcept { LogicalCr4_ = Cr4; }
    uint64_t SanitizeCr4Public(uint64_t RequestedCr4) { return SanitizeCr4(RequestedCr4); }

    struct HostDrSlot {
        uint64_t Va = 0;
        uint64_t Rva = 0;
        bool IsWatch = false;
        bool IsStop = false;
        bool Active = false;
    };
    uint64_t GetGuestDr(uint8_t Idx) const noexcept { return GuestDr_[Idx & 7u]; }
    void SetGuestDr(uint8_t Idx, uint64_t Val);
    void ApplyEffectiveDebugRegs();
    bool HasHostDrSlots() const noexcept { return HostDrActiveMask_ != 0u; }
    bool MatchHostDrSlot(uint64_t Rip, uint64_t Dr6, HostDrSlot& OutSlot) const noexcept;
    static WHV_REGISTER_NAME GprRegName(size_t Idx) noexcept;
    uint64_t QueryAndSyncDirtyPages(KevlarMem::DirtyPageTracker& Tracker);

    // Fast VP0 register helpers used by exit dispatcher.
    bool GetVpU64(WHV_REGISTER_NAME Name, uint64_t& Out) const;
    bool SetVpU64(WHV_REGISTER_NAME Name, uint64_t Val);
    bool GetVpRegs(const WHV_REGISTER_NAME* Names, uint32_t Count, WHV_REGISTER_VALUE* Vals) const;
    bool SetVpRegs(const WHV_REGISTER_NAME* Names, uint32_t Count, const WHV_REGISTER_VALUE* Vals);

    // Nested SVM guest-state helpers (transparent on flat WHP).
    bool IsNestedSvmActive() const noexcept { return NestedSvmActive_; }
    bool IsInL1Trap() const noexcept { return InL1Trap_; }
    void SetInL1Trap(bool V) noexcept { InL1Trap_ = V; }
    SvmVmcb* GetVmcb() const noexcept { return Vmcb_; }
    uint64_t GetL1LoopRip() const noexcept { return L1LoopRip_; }
    uint64_t GetL1VmexitTrapRip() const noexcept { return L1VmexitTrapRip_; }
    bool QueryVpInNestedL2() const noexcept;
    bool IsGuestStateInVmcb() const noexcept;
    bool GetGuestU64(WHV_REGISTER_NAME Name, uint64_t& Out) const;
    bool SetGuestU64(WHV_REGISTER_NAME Name, uint64_t Val);
    bool BounceL2ToL1ForVmcbReload(uint64_t ResumeRip);

    // Synchronize state between WHP VP0 and ShadowUc for legacy Unicorn hook callbacks.
    bool SyncCoreRegsToShadow(uint64_t OverrideRip = 0) const;
    bool SyncCoreRegsFromShadow(bool SyncRip = true);
    bool SyncFullStateToShadow(uint64_t OverrideRip = 0) const;
    bool SyncFullStateFromShadow(bool SyncRip = true);

private:
    uint64_t SanitizeCr4(uint64_t RequestedCr4);
    bool ReadXsaveToState(GuestCpuState& Out) const;
    bool WriteXsaveFromState(const GuestCpuState& State);
    void ReadXmmRegsToState(GuestCpuState& Out) const;
    void WriteXmmRegsFromState(const GuestCpuState& State);

    uc_engine* ShadowUc_ = nullptr;
    bool AllowUnicornFallback_ = true;
    bool PreferVp0_ = true;
    WhpDynLoad::WhpApi Api_{};
    WHV_PARTITION_HANDLE Part_ = nullptr;
    uint32_t VpIndex_ = 0xFFFFFFFFu;
    DWORD OwnerOsTid_ = 0;
    bool Initialized_ = false;
    bool Registered_ = false;
    bool UseHwDirtyTracking_ = false;
    bool EnableRxDirtyFallback_ = false;
    bool SupportsVpStateXsave_ = false;
    bool SupportsLegacyXsave_ = false;
    bool SupportsRdtscExit_ = false;
    bool NestedSvmActive_ = false;
    bool InL1Trap_ = false;
    mutable uint8_t LastSyncedCr8_ = 0;
    SvmVmcb* Vmcb_ = nullptr;
    uint64_t L1LoopRip_ = 0;
    uint64_t L1VmexitTrapRip_ = 0;
    uint64_t LogicalCr3_ = 0x1AD002ULL;
    uint64_t LogicalCr0_ = 0x80050033ULL;
    uint64_t LogicalCr4_ = 0x000406F8ULL;
    std::array<uint64_t, 8> GuestDr_{ 0, 0, 0, 0, 0, 0, 0xFFFF0FF0ULL, 0x400ULL };
    std::array<HostDrSlot, 4> HostDrSlots_{};
    uint8_t HostDrActiveMask_ = 0;
    uint64_t LocalTlbEpoch_ = 0;
    // Strip PCIDE (bit 17) and PKE (bit 22) rejected on this host, plus SMAP (bit 21):
    // Windows x64 kernel leaves CR4.SMAP=0 so CPL0 reads of user-mapped pages (e.g. 0x7ffe0000
    // KUSER_SHARED_DATA alias and IOCTL user buffers) succeed without STAC/CLAC.
    uint64_t RejectedCr4Mask_ = (1ULL << 17) | (1ULL << 21) | (1ULL << 22);
    uint32_t CachedMxCsrMask_ = 0xFFFFu;
    mutable uint64_t CachedSpanBase_ = 0;
    mutable uint64_t CachedSpanEnd_ = 0;
    mutable const uint8_t* CachedSpanHost_ = nullptr;
    mutable uint64_t CachedSpanMutEpoch_ = 0;
    const std::atomic<bool>* ExternalStopFlag_ = nullptr;
    std::atomic<bool> StopRequested_{ false };
    std::string LastSwitchReason_;
    std::string LastInitError_;
};

// Called from watchdog thread on --max-seconds expiration and shutdown.
void CancelAllActiveWhpBackends();
// Called when terminating a specific worker thread.
void CancelWhpBackendsForOsTid(DWORD OsTid);
// Called by UnicornMem::SetPageProtection and GuestPageTables::ApplyPteValueToEngine for cross-VP TLB shootdown.
void NotifyWhpMemoryLayoutChanged();
void NotifyWhpPageOverride(uint64_t PageVa, bool Present, void* HostPage, uint32_t UcPerms);
void NotifyWhpRangeUnmap(uint64_t StartVa, uint64_t Size);
void NotifyWhpPageOverridesBatch(const WhpPageOverrideItem* Items, size_t Count);

// Thread-local marker indicating the current host thread is actively dispatching a WHP VP.
bool IsCurrentThreadRunningWhp() noexcept;
bool IsWhpAvxActiveOnCurrentThread() noexcept;

struct ScopedWhpExecThread {
    bool Prev = false;
    ScopedWhpExecThread() noexcept;
    ~ScopedWhpExecThread() noexcept;
    ScopedWhpExecThread(const ScopedWhpExecThread&) = delete;
    ScopedWhpExecThread& operator=(const ScopedWhpExecThread&) = delete;
};

} // namespace KevlarBackend
