#include "include/unaligned_io.h"
#include "nt_query.h"
#include "api/nt/nt_memory.h"
#include "api/ps/ps_process.h"
#include "core/loader/environment.h"
#include "core/loader/kernel_structs.h"
#include "core/registry/virtual_fs.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/memory/unicorn_memory.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/kevlar_telemetry.h"

static std::mutex gCallerRvaLock;
static uint64_t gNtQueryCallerRvaStack[8] = {};
static int gCallerRvaStackTop = 0;

static uc_engine* GetActiveEngine() {
    auto Engine = UnicornThread::GetCurrentEngine();
    return Engine ? Engine : UnicornEmu::PrimaryEngine;
}

static void PushCallerRva(uint64_t Rva) {
    std::lock_guard<std::mutex> lk(gCallerRvaLock);
    if (gCallerRvaStackTop < 8) gNtQueryCallerRvaStack[gCallerRvaStackTop++] = Rva;
}
static uint64_t PopCallerRva(void) {
    std::lock_guard<std::mutex> lk(gCallerRvaLock);
    return (gCallerRvaStackTop > 0) ? gNtQueryCallerRvaStack[--gCallerRvaStackTop] : 0;
}

static const char* GetSystemInfoClassName(uint32_t cls) {
    static const char* const kNames[] = {
        "SystemBasicInformation", "SystemProcessorInformation", "SystemPerformanceInformation", "SystemTimeOfDayInformation",
        "SystemPathInformation", "SystemProcessInformation", "SystemCallCountInformation", "SystemDeviceInformation",
        "SystemProcessorPerformanceInformation", "SystemFlagsInformation", "SystemCallTimeInformation", "SystemModuleInformation",
        "SystemLocksInformation", "SystemStackTraceInformation", "SystemPagedPoolInformation", "SystemNonPagedPoolInformation",
        "SystemHandleInformation", "SystemObjectInformation", "SystemPageFileInformation", "SystemVdmInstemulInformation",
        "SystemVdmBopInformation", "SystemFileCacheInformation", "SystemPoolTagInformation", "SystemInterruptInformation",
        "SystemDpcBehaviorInformation", "SystemFullMemoryInformation", "SystemLoadGdiDriverInformation", "SystemUnloadGdiDriverInformation",
        "SystemTimeAdjustmentInformation", "SystemSummaryMemoryInformation", "SystemMirrorMemoryInformation", "SystemPerformanceTraceInformation",
        "SystemObsolete0", "SystemExceptionInformation", "SystemCrashDumpStateInformation", "SystemKernelDebuggerInformation",
        "SystemContextSwitchInformation", "SystemRegistryQuotaInformation", "SystemExtendServiceTableInformation", "SystemPrioritySeperation",
        "SystemVerifierAddDriverInformation", "SystemVerifierRemoveDriverInformation", "SystemProcessorIdleInformation", "SystemLegacyDriverInformation",
        "SystemCurrentTimeZoneInformation", "SystemLookasideInformation", "SystemTimeSlipNotification", "SystemSessionCreate",
        "SystemSessionDetach", "SystemSessionInformation", "SystemRangeStartInformation", "SystemVerifierInformation",
        "SystemVerifierThunkExtend", "SystemSessionProcessInformation", "SystemLoadGdiDriverInSystemSpace", "SystemNumaProcessorMap",
        "SystemPrefetcherInformation", "SystemExtendedProcessInformation", "SystemRecommendedSharedDataAlignment", "SystemComPlusPackage",
        "SystemNumaAvailableMemory", "SystemProcessorPowerInformation", "SystemEmulationBasicInformation", "SystemEmulationProcessorInformation",
        "SystemExtendedHandleInformation", "SystemLostDelayedWriteInformation", "SystemBigPoolInformation", "SystemSessionPoolTagInformation",
        "SystemSessionMappedViewInformation", "SystemHotpatchInformation", "SystemObjectSecurityMode", "SystemWatchdogTimerHandler",
        "SystemWatchdogTimerInformation", "SystemLogicalProcessorInformation", "SystemWow64SharedInformationObsolete", "SystemRegisterFirmwareTableInformationHandler",
        "SystemFirmwareTableInformation", "SystemModuleInformationEx", "SystemVerifierTriageInformation", "SystemSuperfetchInformation",
        "SystemMemoryListInformation", "SystemFileCacheInformationEx", "SystemThreadPriorityClientIdInformation", "SystemProcessorIdleCycleTimeInformation",
        "SystemVerifierCancellationInformation", "SystemProcessorPowerInformationEx", "SystemRefTraceInformation", "SystemSpecialPoolInformation",
        "SystemProcessIdInformation", "SystemErrorPortInformation", "SystemBootEnvironmentInformation", "SystemHypervisorInformation",
        "SystemVerifierInformationEx", "SystemTimeZoneInformation", "SystemImageFileExecutionOptionsInformation", "SystemCoverageInformation",
        "SystemPrefetchPatchInformation", "SystemVerifierFaultsInformation", "SystemSystemPartitionInformation", "SystemSystemDiskInformation",
        "SystemProcessorPerformanceDistribution", "SystemNumaProximityNodeInformation", "SystemDynamicTimeZoneInformation", "SystemCodeIntegrityInformation",
        "SystemProcessorMicrocodeUpdateInformation", "SystemProcessorBrandString", "SystemVirtualAddressInformation", "SystemLogicalProcessorAndGroupInformation",
        "SystemProcessorCycleTimeInformation", "SystemStoreInformation", "SystemRegistryAppendString", "SystemAitSamplingValue",
        "SystemVhdBootInformation", "SystemCpuQuotaInformation", "SystemNativeBasicInformation", "SystemErrorPortTimeouts",
        "SystemLowPriorityIoInformation", "SystemTpmBootEntropyInformation", "SystemVerifierCountersInformation", "SystemPagedPoolInformationEx",
        "SystemSystemPtesInformationEx", "SystemNodeDistanceInformation", "SystemAcpiAuditInformation", "SystemBasicPerformanceInformation",
        "SystemQueryPerformanceCounterInformation", "SystemSessionBigPoolInformation", "SystemBootGraphicsInformation", "SystemScrubPhysicalMemoryInformation",
        "SystemBadPageInformation", "SystemProcessorProfileControlArea", "SystemCombinePhysicalMemoryInformation", "SystemEntropyInterruptTimingInformation",
        "SystemConsoleInformation", "SystemPlatformBinaryInformation", "SystemPolicyInformation", "SystemHypervisorProcessorCountInformation",
        "SystemDeviceDataInformation", "SystemDeviceDataEnumerationInformation", "SystemMemoryTopologyInformation", "SystemMemoryChannelInformation",
        "SystemBootLogoInformation", "SystemProcessorPerformanceInformationEx", "SystemCriticalProcessErrorLogInformation", "SystemSecureBootPolicyInformation",
        "SystemPageFileInformationEx", "SystemSecureBootInformation", "SystemEntropyInterruptTimingRawInformation", "SystemPortableWorkspaceEfiLauncherInformation",
        "SystemFullProcessInformation", "SystemKernelDebuggerInformationEx", "SystemBootMetadataInformation", "SystemSoftRebootInformation",
        "SystemElamCertificateInformation", "SystemOfflineDumpConfigInformation", "SystemProcessorFeaturesInformation", "SystemRegistryReconciliationInformation",
        "SystemEdidInformation", "SystemManufacturingInformation", "SystemEnergyEstimationConfigInformation", "SystemHypervisorDetailInformation",
        "SystemProcessorCycleStatsInformation", "SystemVmGenerationCountInformation", "SystemTrustedPlatformModuleInformation", "SystemKernelDebuggerFlags",
        "SystemCodeIntegrityPolicyInformation", "SystemIsolatedUserModeInformation", "SystemHardwareSecurityTestInterfaceResultsInformation", "SystemSingleModuleInformation",
        "SystemAllowedCpuSetsInformation", "SystemVsmProtectionInformation", "SystemInterruptCpuSetsInformation", "SystemSecureBootPolicyFullInformation",
        "SystemCodeIntegrityPolicyFullInformation", "SystemAffinitizedInterruptProcessorInformation", "SystemRootSiloInformation", "SystemCpuSetInformation",
        "SystemCpuSetTagInformation", "SystemWin32WerStartCallout", "SystemSecureKernelProfileInformation", "SystemCodeIntegrityPlatformManifestInformation",
        "SystemInterruptSteeringInformation", "SystemSupportedProcessorArchitectures", "SystemMemoryUsageInformation", "SystemCodeIntegrityCertificateInformation",
        "SystemPhysicalMemoryInformation", "SystemControlFlowTransition", "SystemKernelDebuggingAllowed", "SystemActivityModerationExeState",
        "SystemActivityModerationUserSettings", "SystemCodeIntegrityPoliciesFullInformation", "SystemCodeIntegrityUnlockInformation", "SystemIntegrityQuotaInformation",
        "SystemFlushInformation", "SystemProcessorIdleMaskInformation", "SystemSecureDumpEncryptionInformation", "SystemWriteConstraintInformation",
        "SystemKernelVaShadowInformation", "SystemHypervisorSharedPageInformation", "SystemFirmwareBootPerformanceInformation", "SystemCodeIntegrityVerificationInformation",
        "SystemFirmwarePartitionInformation", "SystemSpeculationControlInformation", "SystemDmaGuardPolicyInformation", "SystemEnclaveLaunchControlInformation",
        "SystemWorkloadAllowedCpuSetsInformation", "SystemCodeIntegrityUnlockModeInformation", "SystemLeapSecondInformation", "SystemFlags2Information",
        "SystemSecurityModelInformation", "SystemCodeIntegritySyntheticCacheInformation", "SystemFeatureConfigurationInformation", "SystemFeatureConfigurationSectionInformation",
        "SystemFeatureUsageSubscriptionInformation", "SystemSecureSpeculationControlInformation", "SystemSpacesBootInformation", "SystemFwRamdiskInformation",
        "SystemWheaIpmiHardwareInformation", "SystemDifSetRuleClassInformation", "SystemDifClearRuleClassInformation", "SystemDifApplyPluginVerificationOnDriver",
        "SystemDifRemovePluginVerificationOnDriver", "SystemShadowStackInformation", "SystemBuildVersionInformation", "SystemPoolLimitInformation",
        "SystemCodeIntegrityAddDynamicStore", "SystemCodeIntegrityClearDynamicStores", "SystemDifPoolTrackingInformation", "SystemPoolZeroingInformation",
        "SystemDpcWatchdogInformation", "SystemDpcWatchdogInformation2", "SystemSupportedProcessorArchitectures2", "SystemSingleProcessorRelationshipInformation",
        "SystemXfgCheckFailureInformation", "SystemIommuStateInformation", "SystemHypervisorMinrootInformation", "SystemHypervisorBootPagesInformation",
        "SystemPointerAuthInformation", "SystemSecureKernelDebuggerInformation", "SystemOriginalImageFeatureInformation"
    };
    return (cls < (sizeof(kNames) / sizeof(kNames[0]))) ? kNames[cls] : "Unknown";
}

static NTSTATUS SafeNtQuerySystemInformation(uint32_t Class, uintptr_t Buf, ULONG Len, PULONG RetLen) {
    __try {
        return NtQuerySystemInformation(Class, Buf, Len, RetLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}SafeNtQuerySystemInformation CRASH: class=0x%x buf=0x%llx len=0x%x retLen=%p exception=0x%08x{RESET}\n",
            Class, (uint64_t)Buf, Len, RetLen, GetExceptionCode());
        return 0xC0000005;
    }
}

static NTSTATUS SafeNtQuerySystemInformationLocalBuf(uint32_t Class, ULONG Len, PULONG RetLen, uint8_t* LocalBuf, ULONG LocalBufSize) {
    ULONG RequiredLen = 0;
    NTSTATUS Status;
    __try {
        Status = NtQuerySystemInformation(Class, LocalBuf, LocalBufSize, &RequiredLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}SafeNtQuerySystemInformationLocalBuf CRASH: class=0x%x exception=0x%08x{RESET}\n",
            Class, GetExceptionCode());
        Status = 0xC0000005;
    }
    if (RetLen) *RetLen = RequiredLen;
    return Status;
}

static uint64_t GetNtQueryCallerRva(void) {
    uint64_t StackPtr = 0;
    auto Engine = GetActiveEngine();
    if (!Engine) return 0;
    uc_reg_read(Engine, UC_X86_REG_RSP, &StackPtr);
    uint64_t RetAddr = 0;
    if (StackPtr && uc_mem_read(Engine, StackPtr, &RetAddr, 8) == UC_ERR_OK) {
        if (RetAddr >= SYSMOD_BASE_UC && RetAddr < SYSMOD_BASE_UC + 0x10000000ULL) {
            return RetAddr - SYSMOD_BASE_UC;
        }
        if (RetAddr >= DRIVER_BASE_UC && RetAddr < DRIVER_BASE_UC + 0x10000000ULL) {
            return RetAddr - DRIVER_BASE_UC;
        }
    }
    return 0;
}

static bool ShouldInjectHyperVideoModule(const char* modulename) {
    static const char* HyperVDrivers[] = {
        "hypervideo.sys", "vm3dmp.sys", "vboxguest.sys", "vboxvideo.sys",
        "vboxsf.sys", "vboxmouse.sys", "prl_kmdd.sys", "vrd.sys",
        "viostor.sys", "vioscsi.sys", "dbgv.sys", "PROCMON23.sys", "dbk64.sys"
    };
    for (int i = 0; i < 13; i++) {
        if (_stricmp(modulename, HyperVDrivers[i]) == 0) return true;
    }
    return false;
}

static uint64_t GetModuleUcBase(PEFile* Module) {
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        if (Mod.Pe == Module) return Mod.UcBase;
    }
    uint64_t HostBase = Module->GetMappedImageBase();
    {
        std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (auto& Region : UnicornEmu::MappedRegions) {
            if (Region.HostPtr == (void*)HostBase)
                return Region.UcBase;
        }
    }
    return HostBase;
}

static uint64_t FindModuleUcBaseByName(const char* ModuleName) {
    std::string NameLower = ModuleName;
    for (auto& C : NameLower) C = (char)tolower((unsigned char)C);

    for (auto& [UcAddr, Entry] : Environment::environment_module) {
        if (!Entry.BaseDllName.Buffer || !Entry.BaseDllName.Length) continue;
        std::wstring WName(Entry.BaseDllName.Buffer, Entry.BaseDllName.Length / sizeof(wchar_t));
        std::string EntryName(WName.begin(), WName.end());
        for (auto& C : EntryName) C = (char)tolower((unsigned char)C);
        if (EntryName == NameLower)
            return (uint64_t)Entry.DllBase;
    }
    return 0;
}

#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_BUFFER_OVERFLOW ((NTSTATUS)0x80000005L)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001L)
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#ifndef STATUS_INVALID_PARAMETER
    // It is now defined in Windows 2008 SDK.
    #define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#define STATUS_CONFLICTING_ADDRESSES ((NTSTATUS)0xC0000018L)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#define STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)
#define STATUS_INVALID_IMAGE_FORMAT ((NTSTATUS)0xC000007BL)
#define STATUS_NO_TOKEN ((NTSTATUS)0xC000007CL)

#define CURRENT_PROCESS ((HANDLE)-1)
#define CURRENT_THREAD ((HANDLE)-2)
#define NtCurrentProcess CURRENT_PROCESS

static bool IsBlacklistedModule(const char* ModuleName) {
    static const char* Blacklist[] = {
        "vmci.sys", "vsock.sys", "vmx86.sys", "vmnet.sys",
        "vmnetbridge.sys", "vmnetuserif.sys", "vmnetadapter.sys", "hcmon.sys", "vm3dmp.sys",
        "vm3dmp-debug.sys", "vm3dmp-stats.sys", "vm3dmp_loader.sys",
        "vmhgfs.sys", "vmmouse.sys", "vmusbmouse.sys", "vmrawdsk.sys",
        "vmmemctl.sys", "vmxnet3.sys",
        "parsecvusba.sys",
        "droidcamvideo.sys", "droidcamaudio.sys",
        "iriuna0.sys",
        "vbaudio_cable64_win10.sys",
        "vboxguest.sys", "vboxsf.sys", "vboxmouse.sys", "vboxvideo.sys",
        "viostor.sys", "vioscsi.sys", "netkvm.sys", "balloon.sys",
        "vmbusr.sys", "vmbkmclr.sys", "vmgencounter.sys", "hyperkbd.sys", "hypervideo.sys",
    };
    std::string NameLower = ModuleName;
    for (auto& C : NameLower) C = (char)tolower(C);
    for (auto& Bl : Blacklist) {
        if (NameLower == Bl)
            return true;
    }
    return false;
}

NTSTATUS h_NtQuerySystemInformation(uint32_t SystemInformationClass, uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength) {

    uint64_t CallerRva = 0;
    uint64_t StackPtr = 0;
    auto Engine = GetActiveEngine();
    if (Engine) {
        uc_reg_read(Engine, UC_X86_REG_RSP, &StackPtr);
    }
    uint64_t RetAddr = 0;
    if (Engine && StackPtr && uc_mem_read(Engine, StackPtr, &RetAddr, 8) == UC_ERR_OK) {
        if (RetAddr >= DRIVER_BASE_UC && RetAddr < DRIVER_BASE_UC + 0x10000000ULL) {
            CallerRva = RetAddr - DRIVER_BASE_UC;
        }
    }

    auto HostSysInfo = (uintptr_t)UnicornMem::ResolveGuestToHost(SystemInformation);
    bool HostBufValid = (HostSysInfo != 0);
    auto HostRetLenRaw = (uintptr_t)UnicornMem::ResolveGuestToHost((uint64_t)ReturnLength);
    PULONG HostRetLen = HostRetLenRaw ? (PULONG)HostRetLenRaw : nullptr;
    ULONG ReportedRetLen = 0;
    bool HasReportedRetLen = false;
    auto WriteRetLen = [&](ULONG Val) {
        if ((uintptr_t)ReturnLength == 0) return;
        if (HostRetLenRaw) {
            *(PULONG)HostRetLenRaw = Val;
        } else {
            if (Engine) {
                uc_mem_write(Engine, (uint64_t)ReturnLength, &Val, sizeof(ULONG));
            }
        }
        ReportedRetLen = Val;
        HasReportedRetLen = true;
    };

    const auto ActiveProf = KevlarTelemetry::GetProfileSnapshot();
    const bool IsGuestVmProfile = (ActiveProf.Loaded && ActiveProf.HypervisorPresent && ActiveProf.HypervisorVendor != "Microsoft Hv");
    const char* ClassName = GetSystemInfoClassName(SystemInformationClass);
    Logger::Log("{CYN}NtQuerySystemInformation: class=0x%x (%s) buf=0x%llx hostBuf=0x%llx valid=%d len=0x%x retLen=%p hostRetLen=%p caller=drv+0x%llx{RESET}\n",
        SystemInformationClass, ClassName, (uint64_t)SystemInformation, (uint64_t)HostSysInfo, HostBufValid, SystemInformationLength, ReturnLength, HostRetLen, CallerRva);

    NTSTATUS SyntheticStatus = 0;
    if (NtQueryDetail::TryHandleSyntheticSysInfoQuery(
            SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength,
            HostSysInfo, HostBufValid, CallerRva, IsGuestVmProfile, Engine, SyntheticStatus)) {
        return SyntheticStatus;
    }

    auto WriteBuf = [&](const uint8_t* Src, ULONG Len) {
        if (HostBufValid) {
            memcpy((void*)HostSysInfo, Src, Len);
        } else if (Engine) {
            uc_mem_write(Engine, SystemInformation, Src, Len);
        }
    };

    if (SystemInformationClass == 0x1C) { // SystemTimeAdjustmentInformation (12 B)
        constexpr ULONG kReq = 12u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0)
            return STATUS_INFO_LENGTH_MISMATCH;
        uint8_t AdjBuf[12] = {};
        WriteLe<uint32_t>(AdjBuf + 0x00, static_cast<uint32_t>(GetVirtualTimerResolution100Ns()));
        WriteLe<uint32_t>(AdjBuf + 0x04, static_cast<uint32_t>(156250u));
        AdjBuf[0x08] = 1u;
        WriteBuf(AdjBuf, kReq);
        return STATUS_SUCCESS;
    }

    if (SystemInformationClass == 0x7C) { // SystemQueryPerformanceCounterInformation (12 B)
        constexpr ULONG kReq = 12u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0)
            return STATUS_INFO_LENGTH_MISMATCH;
        uint32_t QpcInfo[3] = { 1u, 0u /*KernelTransition=0 (QpcBypassEnabled=0)*/, 1u };
        WriteBuf((const uint8_t*)QpcInfo, kReq);
        return STATUS_SUCCESS;
    }

    if (SystemInformationClass == 0x6B) { // SystemLogicalProcessorAndGroupInformation
        return NtQueryDetail::QuerySyntheticLogicalProcessorRelationship(
            0xFFFFu /*RelationAll*/, 0ULL, SystemInformation, SystemInformationLength, ReturnLength);
    }

    const bool NeedsFullModuleEnum = (SystemInformationClass == 0x0B || SystemInformationClass == 0x4D);
    if (!NeedsFullModuleEnum) {
        Logger::Log("  {YEL}NtQuerySystemInformation: rejecting unhandled class=0x%x (%s) without host passthrough -> STATUS_INVALID_INFO_CLASS{RESET}\n",
            SystemInformationClass, ClassName);
        return (NTSTATUS)0xC0000003L;
    }

    struct GuestModuleRecord {
        RTL_PROCESS_MODULE_INFORMATION Base = {};
        uint32_t CheckSum = 0;
        uint32_t TimeDateStamp = 0;
        uint64_t DefaultBase = 0;
    };

    auto ReadGuestWideToAnsi = [](const UNICODE_STRING& Us) -> std::string {
        if (!Us.Buffer || Us.Length < sizeof(wchar_t))
            return {};
        const wchar_t* HostW = (const wchar_t*)UnicornMem::UcToHost((uint64_t)Us.Buffer);
        if (!HostW)
            return {};
        size_t Chars = Us.Length / sizeof(wchar_t);
        if (Chars > 255) Chars = 255;
        std::string Out;
        Out.reserve(Chars);
        for (size_t I = 0; I < Chars; ++I) {
            wchar_t W = HostW[I];
            if (W == 0) break;
            Out.push_back((W < 0x80) ? (char)W : '?');
        }
        return Out;
    };

    auto PopulatePeHeaderFields = [](GuestModuleRecord& Rec) {
        const auto* Img = (const uint8_t*)UnicornMem::UcToHost(Rec.Base.ImageBase);
        if (!Img) return;
        const auto* Dos = (const IMAGE_DOS_HEADER*)Img;
        if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || Dos->e_lfanew > 0x1000)
            return;
        const auto* Nt = (const IMAGE_NT_HEADERS64*)(Img + Dos->e_lfanew);
        if (Nt->Signature != IMAGE_NT_SIGNATURE)
            return;
        if (Rec.CheckSum == 0) Rec.CheckSum = Nt->OptionalHeader.CheckSum;
        if (Rec.TimeDateStamp == 0) Rec.TimeDateStamp = Nt->FileHeader.TimeDateStamp;
        if (Nt->OptionalHeader.ImageBase != 0) Rec.DefaultBase = Nt->OptionalHeader.ImageBase;
    };

    std::vector<GuestModuleRecord> ModList;
    ModList.reserve(96);
    bool SawSelfDriver = false;
    bool SawHyperVideo = false;
    uint64_t HyperVideoBase = 0;

    auto AppendKldrRecord = [&](const KLDR_DATA_TABLE_ENTRY& Entry) {
        uint64_t BaseVa = (uint64_t)Entry.DllBase;
        if (!BaseVa || UnicornMem::UcToHost(BaseVa) == nullptr)
            return;
        std::string FullPath = ReadGuestWideToAnsi(Entry.FullDllName);
        std::string BaseName = ReadGuestWideToAnsi(Entry.BaseDllName);
        if (FullPath.empty() && !BaseName.empty()) {
            FullPath = std::string("\\SystemRoot\\system32\\drivers\\") + BaseName;
        }
        if (FullPath.empty())
            return;
        const char* BasePtr = FullPath.c_str();
        if (const char* LastSlash = strrchr(BasePtr, '\\')) BasePtr = LastSlash + 1;
        if (!IsGuestVmProfile && IsBlacklistedModule(BasePtr))
            return;

        GuestModuleRecord Rec = {};
        uint16_t Idx = (uint16_t)ModList.size();
        Rec.Base.Section = nullptr;
        Rec.Base.MappedBase = BaseVa;
        Rec.Base.ImageBase = BaseVa;
        Rec.Base.ImageSize = Entry.SizeOfImage ? Entry.SizeOfImage : 0x10000u;
        Rec.Base.Flags = Entry.Flags ? Entry.Flags : 0x00000026u;
        Rec.Base.LoadOrderIndex = Idx;
        Rec.Base.InitOrderIndex = Idx;
        Rec.Base.LoadCount = Entry.LoadCount ? Entry.LoadCount : 1u;
        strncpy_s((char*)Rec.Base.FullPathName, sizeof(Rec.Base.FullPathName), FullPath.c_str(), _TRUNCATE);
        const char* StoredPath = (const char*)Rec.Base.FullPathName;
        const char* StoredSlash = strrchr(StoredPath, '\\');
        Rec.Base.OffsetToFileName = StoredSlash ? (uint16_t)((StoredSlash + 1) - StoredPath) : 0u;
        Rec.CheckSum = Entry.CheckSum;
        Rec.TimeDateStamp = Entry.TimeDateStamp;
        Rec.DefaultBase = BaseVa;
        PopulatePeHeaderFields(Rec);

        if (BaseVa == DRIVER_BASE_UC) SawSelfDriver = true;
        if (_stricmp(StoredPath + Rec.Base.OffsetToFileName, "hypervideo.sys") == 0) {
            SawHyperVideo = true;
            HyperVideoBase = BaseVa;
        }
        ModList.push_back(Rec);
    };

    uint64_t ListHeadUc = (uint64_t)Environment::PsLoadedModuleList;
    if (auto* SentinelHost = ListHeadUc ? (const LIST_ENTRY*)UnicornMem::UcToHost(ListHeadUc) : nullptr) {
        uint64_t CurUc = (uint64_t)SentinelHost->Flink;
        for (int Guard = 0; CurUc && CurUc != ListHeadUc && Guard < 512; ++Guard) {
            auto* CurHost = (const KLDR_DATA_TABLE_ENTRY*)UnicornMem::UcToHost(CurUc);
            if (!CurHost) break;
            AppendKldrRecord(*CurHost);
            CurUc = (uint64_t)CurHost->InLoadOrderLinks.Flink;
        }
    }

    if (!SawSelfDriver && UnicornMem::UcToHost(DRIVER_BASE_UC) != nullptr) {
        GuestModuleRecord SelfRec = {};
        uint16_t Idx = (uint16_t)ModList.size();
        uint32_t SelfSize = drvObj.DriverSize;
        if (!SelfSize) {
            if (auto* MainMod = PEFile::FindModule("MyDriver"))
                SelfSize = (uint32_t)MainMod->GetVirtualSize();
            else
                SelfSize = 0x10000u;
        }
        std::string Fname = KevlarTelemetry::GetDriverPathSnapshot();
        auto Slash = Fname.find_last_of("\\/");
        std::string BaseName = (Slash != std::string::npos) ? Fname.substr(Slash + 1) : Fname;
        if (BaseName.empty()) BaseName = "MyDriver.sys";
        const std::string Prefix = "\\SystemRoot\\system32\\drivers\\";
        std::string FullNt = Prefix + BaseName;

        SelfRec.Base.MappedBase = DRIVER_BASE_UC;
        SelfRec.Base.ImageBase = DRIVER_BASE_UC;
        SelfRec.Base.ImageSize = SelfSize;
        SelfRec.Base.Flags = 0x00000026u;
        SelfRec.Base.LoadOrderIndex = Idx;
        SelfRec.Base.InitOrderIndex = Idx;
        SelfRec.Base.LoadCount = 1u;
        strncpy_s((char*)SelfRec.Base.FullPathName, sizeof(SelfRec.Base.FullPathName), FullNt.c_str(), _TRUNCATE);
        const char* StoredPath = (const char*)SelfRec.Base.FullPathName;
        const char* StoredSlash = strrchr(StoredPath, '\\');
        SelfRec.Base.OffsetToFileName = StoredSlash ? (uint16_t)((StoredSlash + 1) - StoredPath) : 0u;
        SelfRec.DefaultBase = DRIVER_BASE_UC;
        PopulatePeHeaderFields(SelfRec);
        ModList.push_back(SelfRec);
    }

    if (SystemInformationClass == 0x0B) {
        const ULONG ModCount = (ULONG)ModList.size();
        const ULONG RequiredSize = (ULONG)(offsetof(RTL_PROCESS_MODULES, Modules) +
            (size_t)ModCount * sizeof(RTL_PROCESS_MODULE_INFORMATION));
        WriteRetLen(RequiredSize);

        if (SystemInformationLength < RequiredSize || SystemInformation == 0) {
            if (SystemInformation != 0 && SystemInformationLength >= sizeof(uint32_t)) {
                WriteBuf((const uint8_t*)&ModCount, sizeof(uint32_t));
            }
            if (DIAG_IS_ENABLED()) {
                ModuleQueryEvent Ev = {};
                Ev.Base.Sequence = DIAG_SEQ;
                Ev.Base.AccessType = ACCESS_API;
                Ev.BufferAddr = SystemInformation;
                Ev.BufferLen = SystemInformationLength;
                Ev.RequiredLen = RequiredSize;
                Ev.InitiaStatus = STATUS_INFO_LENGTH_MISMATCH;
                Ev.FinalStatus = STATUS_INFO_LENGTH_MISMATCH;
                Ev.ModuleCountBefore = ModCount;
                Ev.ModuleCountAfter = ModCount;
                DIAG_MODULE_QUERY(Ev);
            }
            return STATUS_INFO_LENGTH_MISMATCH;
        }

        std::vector<uint8_t> OutBuf(RequiredSize, 0);
        auto* OutMods = (RTL_PROCESS_MODULES*)OutBuf.data();
        OutMods->NumberOfModules = ModCount;
        for (ULONG I = 0; I < ModCount; ++I) {
            OutMods->Modules[I] = ModList[I].Base;
        }
        WriteBuf(OutBuf.data(), RequiredSize);

        if (DIAG_IS_ENABLED()) {
            ModuleQueryEvent Ev = {};
            Ev.Base.Sequence = DIAG_SEQ;
            Ev.Base.AccessType = ACCESS_API;
            Ev.BufferAddr = SystemInformation;
            Ev.BufferLen = SystemInformationLength;
            Ev.RequiredLen = RequiredSize;
            Ev.InitiaStatus = 0;
            Ev.FinalStatus = 0;
            Ev.ModuleCountBefore = ModCount;
            Ev.ModuleCountAfter = ModCount;
            Ev.ModuleCountInjected = (IsGuestVmProfile && SawHyperVideo) ? 1 : 0;
            if (Ev.ModuleCountInjected > 0) {
                strncpy(Ev.InjectedModuleName, "hypervideo.sys", sizeof(Ev.InjectedModuleName) - 1);
                Ev.InjectedModuleBase = HyperVideoBase;
            }
            DIAG_MODULE_QUERY(Ev);
        }

        static int ModuleQueryCount = 0;
        if (++ModuleQueryCount <= 2) {
            Logger::Log("  {CYN}=== SystemModuleInformation response #%d: %u hermetic modules ==={RESET}\n",
                ModuleQueryCount, ModCount);
        }
        return STATUS_SUCCESS;
    }

    // SystemInformationClass == 0x4D (SystemModuleInformationEx: RTL_PROCESS_MODULE_INFORMATION_EX chain + USHORT 0 terminator)
    constexpr size_t kModExStride = 0x140u; // 320 bytes on Windows x64
    const ULONG ModCount = (ULONG)ModList.size();
    const ULONG RequiredSize = (ULONG)((size_t)ModCount * kModExStride + sizeof(uint16_t));
    WriteRetLen(RequiredSize);

    if (SystemInformationLength < RequiredSize || SystemInformation == 0) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    std::vector<uint8_t> OutBuf(RequiredSize, 0);
    for (ULONG I = 0; I < ModCount; ++I) {
        uint8_t* RecPtr = OutBuf.data() + (size_t)I * kModExStride;
        WriteLe<uint16_t>(RecPtr + 0x00, static_cast<uint16_t>((uint16_t)kModExStride)); // NextOffset
        memcpy(RecPtr + 0x08, &ModList[I].Base, sizeof(RTL_PROCESS_MODULE_INFORMATION));
        WriteLe<uint32_t>(RecPtr + 0x130, static_cast<uint32_t>(ModList[I].CheckSum));
        WriteLe<uint32_t>(RecPtr + 0x134, static_cast<uint32_t>(ModList[I].TimeDateStamp));
        WriteLe<uint64_t>(RecPtr + 0x138, static_cast<uint64_t>(ModList[I].DefaultBase));
    }
    WriteLe<uint16_t>(OutBuf.data() + (size_t)ModCount * kModExStride, static_cast<uint16_t>(0u)); // NextOffset = 0 terminator
    WriteBuf(OutBuf.data(), RequiredSize);
    Logger::Log("  {CYN}SystemModuleInformationEx(0x4D): %u hermetic modules (%u B){RESET}\n", ModCount, RequiredSize);
    return STATUS_SUCCESS;
}

namespace NtQueryDetail {
NTSTATUS QuerySyntheticLogicalProcessorRelationship(
    uint32_t RelationshipFilter,
    uint64_t ScopedCpuMask,
    uintptr_t OutGuestVa,
    ULONG OutBufferLength,
    PULONG ReturnLength)
{
    if (RelationshipFilter > 4u && RelationshipFilter != 0xFFFFu)
        return STATUS_INVALID_PARAMETER;

    const uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
    const uint64_t FullAffinity = (CpuCnt >= 64u) ? ~0ULL : ((1ULL << CpuCnt) - 1ULL);
    const uint64_t EffMask = (ScopedCpuMask != 0ULL) ? (ScopedCpuMask & FullAffinity) : FullAffinity;

    std::vector<uint8_t> Out;
    Out.reserve(0x100u);

    if (RelationshipFilter == 0u || RelationshipFilter == 0xFFFFu) {
        uint8_t Core[0x30] = {};
        WriteLe<uint32_t>(Core + 0x00, static_cast<uint32_t>(0u));
        WriteLe<uint32_t>(Core + 0x04, static_cast<uint32_t>(0x30u));
        Core[0x08] = (CpuCnt > 1u && ScopedCpuMask == 0ULL) ? 1u : 0u;
        WriteLe<uint16_t>(Core + 0x1E, static_cast<uint16_t>(1u));
        WriteLe<uint64_t>(Core + 0x20, static_cast<uint64_t>(EffMask));
        Out.insert(Out.end(), Core, Core + sizeof(Core));
    }
    if (RelationshipFilter == 1u || RelationshipFilter == 0xFFFFu) {
        uint8_t Numa[0x30] = {};
        WriteLe<uint32_t>(Numa + 0x00, static_cast<uint32_t>(1u));
        WriteLe<uint32_t>(Numa + 0x04, static_cast<uint32_t>(0x30u));
        WriteLe<uint32_t>(Numa + 0x08, static_cast<uint32_t>(0u));
        WriteLe<uint16_t>(Numa + 0x1E, static_cast<uint16_t>(1u));
        WriteLe<uint64_t>(Numa + 0x20, static_cast<uint64_t>(FullAffinity));
        Out.insert(Out.end(), Numa, Numa + sizeof(Numa));
    }
    if (RelationshipFilter == 2u || RelationshipFilter == 0xFFFFu) {
        uint8_t Cache[0x38] = {};
        WriteLe<uint32_t>(Cache + 0x00, static_cast<uint32_t>(2u));     // RelationCache
        WriteLe<uint32_t>(Cache + 0x04, static_cast<uint32_t>(0x38u));
        Cache[0x08] = 1u;                    // L1
        Cache[0x09] = 8u;                    // 8-way
        WriteLe<uint16_t>(Cache + 0x0A, static_cast<uint16_t>(64u));    // 64B line
        WriteLe<uint32_t>(Cache + 0x0C, static_cast<uint32_t>(32768u)); // 32 KB
        WriteLe<uint32_t>(Cache + 0x10, static_cast<uint32_t>(2u));     // CacheData
        WriteLe<uint16_t>(Cache + 0x26, static_cast<uint16_t>(1u));     // GroupCount = 1
        WriteLe<uint64_t>(Cache + 0x28, static_cast<uint64_t>(EffMask));
        Out.insert(Out.end(), Cache, Cache + sizeof(Cache));
    }
    if (RelationshipFilter == 3u || RelationshipFilter == 0xFFFFu) {
        uint8_t Pkg[0x30] = {};
        WriteLe<uint32_t>(Pkg + 0x00, static_cast<uint32_t>(3u));       // RelationProcessorPackage
        WriteLe<uint32_t>(Pkg + 0x04, static_cast<uint32_t>(0x30u));
        WriteLe<uint16_t>(Pkg + 0x1E, static_cast<uint16_t>(1u));
        WriteLe<uint64_t>(Pkg + 0x20, static_cast<uint64_t>(FullAffinity));
        Out.insert(Out.end(), Pkg, Pkg + sizeof(Pkg));
    }
    if (RelationshipFilter == 4u || RelationshipFilter == 0xFFFFu) {
        uint8_t Grp[0x50] = {};
        WriteLe<uint32_t>(Grp + 0x00, static_cast<uint32_t>(4u));
        WriteLe<uint32_t>(Grp + 0x04, static_cast<uint32_t>(0x50u));
        WriteLe<uint16_t>(Grp + 0x08, static_cast<uint16_t>(1u));
        WriteLe<uint16_t>(Grp + 0x0A, static_cast<uint16_t>(1u));
        Grp[0x20] = (uint8_t)((CpuCnt > 64u) ? 64u : CpuCnt);
        Grp[0x21] = (uint8_t)((CpuCnt > 64u) ? 64u : CpuCnt);
        WriteLe<uint64_t>(Grp + 0x48, static_cast<uint64_t>(FullAffinity));
        Out.insert(Out.end(), Grp, Grp + sizeof(Grp));
    }

    const ULONG Req = (ULONG)Out.size();
    auto* Engine = GetActiveEngine();
    if (ReturnLength) {
        if (auto* HostRet = (ULONG*)UnicornMem::ResolveGuestToHost((uint64_t)ReturnLength)) {
            *HostRet = Req;
        } else if (Engine) {
            uc_mem_write(Engine, (uint64_t)ReturnLength, &Req, sizeof(Req));
        }
    }
    if (OutBufferLength < Req || OutGuestVa == 0)
        return STATUS_INFO_LENGTH_MISMATCH;

    size_t Written = 0;
    while (Written < Req) {
        const uint64_t CurVa = (uint64_t)OutGuestVa + Written;
        const size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        const size_t Chunk = (Req - Written < PageRem) ? (size_t)(Req - Written) : PageRem;
        if (auto* HostChunk = UnicornMem::ResolveGuestToHost(CurVa)) {
            memcpy(HostChunk, Out.data() + Written, Chunk);
        } else if (Engine) {
            uc_mem_write(Engine, CurVa, Out.data() + Written, Chunk);
        }
        Written += Chunk;
    }
    return STATUS_SUCCESS;
}
} // namespace NtQueryDetail

NTSTATUS h_NtQuerySystemInformationEx(
    uint32_t SystemInformationClass, PVOID InputBuffer, ULONG InputBufferLength,
    uintptr_t SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength)
{
    if (SystemInformationClass == 0x6B) {
        if (!InputBuffer || InputBufferLength < sizeof(uint32_t))
            return STATUS_INVALID_PARAMETER;
        uint32_t RelFilter = 0xFFFFu;
        if (const auto* HostIn = (const uint32_t*)UnicornMem::ResolveGuestToHost((uint64_t)InputBuffer)) {
            RelFilter = *HostIn;
        } else if (auto* Engine = GetActiveEngine()) {
            if (uc_mem_read(Engine, (uint64_t)InputBuffer, &RelFilter, sizeof(RelFilter)) != UC_ERR_OK)
                return STATUS_INVALID_PARAMETER;
        }
        return NtQueryDetail::QuerySyntheticLogicalProcessorRelationship(
            RelFilter, 0ULL, SystemInformation, SystemInformationLength, ReturnLength);
    }
    return h_NtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
}
