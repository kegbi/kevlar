#include "core/exec/whp_dynload.h"

#include <cstdio>
#include <cstring>
#include <mutex>
#include <sstream>

namespace WhpDynLoad {

namespace {

std::once_flag gProbeOnce;
std::once_flag gSmokeProbeOnce;
WhpApi gApi{};
WhpProbeResult gProbe{};

template <typename FnPtr>
bool ResolveRequired(HMODULE Mod, const char* Name, FnPtr& Out, uint32_t& ResolvedCount) {
    FARPROC Proc = GetProcAddress(Mod, Name);
    if (!Proc) {
        Out = nullptr;
        return false;
    }
    Out = reinterpret_cast<FnPtr>(Proc);
    ++ResolvedCount;
    return true;
}

template <typename FnPtr>
bool ResolveOptional(HMODULE Mod, const char* Name, FnPtr& Out) {
    FARPROC Proc = GetProcAddress(Mod, Name);
    if (!Proc) {
        Out = nullptr;
        return false;
    }
    Out = reinterpret_cast<FnPtr>(Proc);
    return true;
}

std::string HexU64(uint64_t V) {
    char Buf[32] = {};
    snprintf(Buf, sizeof(Buf), "0x%llx", (unsigned long long)V);
    return std::string(Buf);
}

std::string HexU32(uint32_t V) {
    char Buf[32] = {};
    snprintf(Buf, sizeof(Buf), "0x%08lx", (unsigned long)V);
    return std::string(Buf);
}

std::string JsonEscape(const std::string& In) {
    std::string Out;
    Out.reserve(In.size() + 8);
    for (unsigned char C : In) {
        switch (C) {
        case '\"': Out += "\\\""; break;
        case '\\': Out += "\\\\"; break;
        case '\b': Out += "\\b"; break;
        case '\f': Out += "\\f"; break;
        case '\n': Out += "\\n"; break;
        case '\r': Out += "\\r"; break;
        case '\t': Out += "\\t"; break;
        default:
            if (C < 0x20) {
                char Buf[8] = {};
                snprintf(Buf, sizeof(Buf), "\\u%04x", (unsigned)C);
                Out += Buf;
            } else {
                Out.push_back((char)C);
            }
            break;
        }
    }
    return Out;
}

const char* FindWhpIncompatibleFlag(const BackendFlagRequirements& Flags, const WhpProbeResult& ProbeResult) {
    if (Flags.Diag) return "--diag";
    if (Flags.ModReads) return "--modreads";
    if (Flags.Trace) return "--trace";
    if (Flags.CheckTrace) return "--check";
    if (Flags.AflBitmap) return "--afl-bitmap";
    if (Flags.CoverageOut) return "--coverage-out";
    if (Flags.CoverageBase) return "--coverage-base";
    if (Flags.BbRing) return "--bb-ring";
    if (Flags.MaxInsns) return "--max-insns";
    if (Flags.ProfileKstruct) return "--profile-kstruct";
    if (Flags.WatchDrvWrites &&
        !(ProbeResult.SupportsNestedSvm && ProbeResult.SupportsNpt1Gb && Flags.RequestedNested != NestedVirtPolicy::Off)) {
        return "--watch-drv-writes";
    }
    if (Flags.Gdb) return "--gdb";
    const size_t TotalHwBpSlots = Flags.WatchRvaCount + (Flags.HasStopRva ? 1u : 0u);
    if (TotalHwBpSlots > 4u) {
        return (Flags.WatchRvaCount > 0) ? "--watch-rva" : "--stop-rva";
    }
    if (Flags.HostStepSimd) return "--host-step-simd";
    if (Flags.TimingModel && !ProbeResult.SupportsRdtscExit) return "--timing-model";
    return nullptr;
}

bool HasBlockHookOrInspectFlag(const BackendFlagRequirements& Flags) {
    return Flags.Diag ||
           Flags.ModReads ||
           Flags.Trace ||
           Flags.CheckTrace ||
           Flags.AflBitmap ||
           Flags.CoverageOut ||
           Flags.CoverageBase ||
           Flags.BbRing ||
           Flags.MaxInsns ||
           Flags.ProfileKstruct ||
           Flags.WatchDrvWrites ||
           Flags.Gdb ||
           Flags.HasStopRva;
}

void RunProbeLocked() {
    gProbe = WhpProbeResult{};
    gProbe.RequiredExportsTotal = 15;

    HMODULE Mod = LoadLibraryExW(L"WinHvPlatform.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!Mod) {
        gProbe.DllLoaded = false;
        gProbe.Available = false;
        gProbe.Reason = "dll_not_found";
        return;
    }
    gProbe.DllLoaded = true;

    uint32_t Resolved = 0;
    bool AllReq = true;
    AllReq &= ResolveRequired(Mod, "WHvGetCapability", gApi.GetCapability, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvCreatePartition", gApi.CreatePartition, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvSetupPartition", gApi.SetupPartition, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvDeletePartition", gApi.DeletePartition, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvGetPartitionProperty", gApi.GetPartitionProperty, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvSetPartitionProperty", gApi.SetPartitionProperty, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvMapGpaRange", gApi.MapGpaRange, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvUnmapGpaRange", gApi.UnmapGpaRange, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvTranslateGva", gApi.TranslateGva, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvCreateVirtualProcessor", gApi.CreateVirtualProcessor, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvDeleteVirtualProcessor", gApi.DeleteVirtualProcessor, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvRunVirtualProcessor", gApi.RunVirtualProcessor, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvCancelRunVirtualProcessor", gApi.CancelRunVirtualProcessor, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvGetVirtualProcessorRegisters", gApi.GetVirtualProcessorRegisters, Resolved);
    AllReq &= ResolveRequired(Mod, "WHvSetVirtualProcessorRegisters", gApi.SetVirtualProcessorRegisters, Resolved);

    gProbe.RequiredExportsResolved = Resolved;
    gProbe.RequiredExportsPresent = AllReq;

    (void)ResolveOptional(Mod, "WHvResetPartition", gApi.ResetPartition);
    gProbe.HasDirtyBitmapExport = ResolveOptional(Mod, "WHvQueryGpaRangeDirtyBitmap", gApi.QueryGpaRangeDirtyBitmap);
    const bool HasGetVpState = ResolveOptional(Mod, "WHvGetVirtualProcessorState", gApi.GetVirtualProcessorState);
    const bool HasSetVpState = ResolveOptional(Mod, "WHvSetVirtualProcessorState", gApi.SetVirtualProcessorState);
    gProbe.HasVpStateExports = HasGetVpState && HasSetVpState;
    const bool HasGetXsave = ResolveOptional(Mod, "WHvGetVirtualProcessorXsaveState", gApi.GetVirtualProcessorXsaveState);
    const bool HasSetXsave = ResolveOptional(Mod, "WHvSetVirtualProcessorXsaveState", gApi.SetVirtualProcessorXsaveState);
    gProbe.HasLegacyXsaveExports = HasGetXsave && HasSetXsave;

    if (!AllReq) {
        gProbe.Available = false;
        gProbe.Reason = "missing_required_exports";
        return;
    }

    WHV_CAPABILITY Cap{};
    UINT32 Written = 0;
    HRESULT Hr = gApi.GetCapability(WHvCapabilityCodeHypervisorPresent, &Cap, sizeof(Cap), &Written);
    if (FAILED(Hr) || !Cap.HypervisorPresent) {
        gProbe.HypervisorPresent = false;
        gProbe.Available = false;
        gProbe.Reason = FAILED(Hr) ? ("get_capability_failed:" + HexU32((uint32_t)Hr)) : "hypervisor_not_present";
        return;
    }
    gProbe.HypervisorPresent = true;

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeFeatures, &Cap, sizeof(Cap), &Written))) {
        gProbe.Features = Cap.Features.AsUINT64;
        gProbe.SupportsDirtyPageTracking = (Cap.Features.DirtyPageTracking != 0) && gProbe.HasDirtyBitmapExport;
        gProbe.SupportsXsaveState = (Cap.Features.Xsave != 0) && (gProbe.HasVpStateExports || gProbe.HasLegacyXsaveExports);
        gProbe.SupportsLocalApicEmulation = (Cap.Features.LocalApicEmulation != 0);
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeExtendedVmExits, &Cap, sizeof(Cap), &Written))) {
        gProbe.ExtendedVmExits = Cap.ExtendedVmExits.AsUINT64;
        gProbe.SupportsRdtscExit = (Cap.ExtendedVmExits.X64RdtscExit != 0);
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeExceptionExitBitmap, &Cap, sizeof(Cap), &Written))) {
        gProbe.ExceptionExitBitmap = Cap.ExceptionExitBitmap;
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeX64MsrExitBitmap, &Cap, sizeof(Cap), &Written))) {
        gProbe.X64MsrExitBitmap = Cap.X64MsrExitBitmap.AsUINT64;
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorVendor, &Cap, sizeof(Cap), &Written))) {
        gProbe.ProcessorVendor = static_cast<uint32_t>(Cap.ProcessorVendor);
    }

    WHV_PROCESSOR_FEATURES_BANKS Banks{};
    Banks.BanksCount = WHV_PROCESSOR_FEATURES_BANKS_COUNT;
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorFeaturesBanks, &Banks, sizeof(Banks), &Written))) {
        gProbe.ProcessorFeaturesBanksCount = Banks.BanksCount;
        if (Banks.BanksCount >= 1) gProbe.ProcessorFeaturesBank0 = Banks.AsUINT64[0];
        if (Banks.BanksCount >= 2) gProbe.ProcessorFeaturesBank1 = Banks.AsUINT64[1];
    } else {
        Cap = {};
        if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorFeatures, &Cap, sizeof(Cap), &Written))) {
            gProbe.ProcessorFeaturesBanksCount = 1;
            gProbe.ProcessorFeaturesBank0 = Cap.ProcessorFeatures.AsUINT64;
        }
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorXsaveFeatures, &Cap, sizeof(Cap), &Written))) {
        gProbe.XsaveFeatures = Cap.ProcessorXsaveFeatures.AsUINT64;
    }

    Cap = {};
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorPerfmonFeatures, &Cap, sizeof(Cap), &Written))) {
        gProbe.PerfmonFeatures = Cap.ProcessorPerfmonFeatures.AsUINT64;
        gProbe.SupportsLbr = (Cap.ProcessorPerfmonFeatures.LbrSupport != 0);
    }

    UINT32 PhysWidth = 0;
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodePhysicalAddressWidth, &PhysWidth, sizeof(PhysWidth), &Written))) {
        gProbe.PhysicalAddressWidth = PhysWidth;
    }

    UINT64 ProcClk = 0;
    if (SUCCEEDED(gApi.GetCapability(WHvCapabilityCodeProcessorClockFrequency, &ProcClk, sizeof(ProcClk), &Written))) {
        gProbe.ProcessorClockFrequency = ProcClk;
    }

    WHV_X64_PROCESSOR_FEATURES Feat0{};
    Feat0.AsUINT64 = gProbe.ProcessorFeaturesBank0;
    WHV_X64_PROCESSOR_FEATURES1 Feat1{};
    Feat1.AsUINT64 = gProbe.ProcessorFeaturesBank1;
    gProbe.SupportsNestedVirt =
        (gProbe.ProcessorFeaturesBanksCount >= 2) && (Feat1.NestedVirtSupport != 0);
    gProbe.SupportsNestedSvm =
        gProbe.SupportsNestedVirt &&
        gProbe.SupportsLocalApicEmulation &&
        (gProbe.ProcessorVendor == static_cast<uint32_t>(WHvProcessorVendorAmd));
    gProbe.SupportsNpt1Gb =
        ((gProbe.ProcessorFeaturesBanksCount >= 2) && (Feat1.Npt1GbPageSupport != 0)) ||
        (gProbe.SupportsNestedSvm && (Feat0.Page1GbSupport != 0));

    // Fast capability-only probe: skip creating a throwaway smoke partition on normal runs.
    // Call ProbeWithSmokePartition() (used by --whp-check) to run the full smoke partition test.
    gProbe.SmokePartitionOk = false;
    gProbe.SmokePartitionHr = 0;
    gProbe.NestedSvmSmokeOk = false;
    gProbe.NestedSvmSmokeHr = 0;
    gProbe.Available = true;
    gProbe.Reason = "ok";
}

void RunSmokePartitionLocked() {
    if (!gProbe.Available || !gApi.CreatePartition || !gApi.SetPartitionProperty ||
        !gApi.SetupPartition || !gApi.DeletePartition) {
        return;
    }
    WHV_PARTITION_HANDLE Part = nullptr;
    HRESULT Hr = gApi.CreatePartition(&Part);
    if (FAILED(Hr) || !Part) {
        gProbe.SmokePartitionOk = false;
        gProbe.SmokePartitionHr = (int32_t)Hr;
        gProbe.Available = false;
        gProbe.Reason = "create_partition_failed:" + HexU32((uint32_t)Hr);
        return;
    }

    auto SetProp = [&](WHV_PARTITION_PROPERTY_CODE Code, const WHV_PARTITION_PROPERTY& Prop, UINT32 Size) -> HRESULT {
        return gApi.SetPartitionProperty(Part, Code, &Prop, Size);
    };

    WHV_PARTITION_PROPERTY Prop{};
    Prop.ProcessorCount = 1;
    Hr = SetProp(WHvPartitionPropertyCodeProcessorCount, Prop, sizeof(Prop.ProcessorCount));

    if (SUCCEEDED(Hr) && gProbe.ProcessorFeaturesBank0 != 0) {
        Prop = {};
        Prop.ProcessorFeatures.AsUINT64 = gProbe.ProcessorFeaturesBank0;
        Hr = SetProp(WHvPartitionPropertyCodeProcessorFeatures, Prop, sizeof(Prop.ProcessorFeatures));
    }

    if (SUCCEEDED(Hr)) {
        WHV_EXTENDED_VM_EXITS HostExits{};
        HostExits.AsUINT64 = gProbe.ExtendedVmExits;
        WHV_EXTENDED_VM_EXITS ReqExits{};
        ReqExits.ExceptionExit = HostExits.ExceptionExit;
        ReqExits.X64CpuidExit = HostExits.X64CpuidExit;
        ReqExits.X64MsrExit = HostExits.X64MsrExit;
        ReqExits.X64RdtscExit = HostExits.X64RdtscExit;
        Prop = {};
        Prop.ExtendedVmExits = ReqExits;
        Hr = SetProp(WHvPartitionPropertyCodeExtendedVmExits, Prop, sizeof(Prop.ExtendedVmExits));
    }

    if (SUCCEEDED(Hr)) {
        Hr = gApi.SetupPartition(Part);
    }

    gApi.DeletePartition(Part);
    Part = nullptr;

    gProbe.SmokePartitionHr = (int32_t)Hr;
    if (FAILED(Hr)) {
        gProbe.SmokePartitionOk = false;
        gProbe.Available = false;
        gProbe.Reason = "setup_partition_failed:" + HexU32((uint32_t)Hr);
        return;
    }

    gProbe.SmokePartitionOk = true;
    gProbe.Available = true;
    gProbe.Reason = "ok";

    if (gProbe.SupportsNestedSvm && gApi.CreateVirtualProcessor && gApi.DeleteVirtualProcessor) {
        WHV_PARTITION_HANDLE NPart = nullptr;
        HRESULT NHr = gApi.CreatePartition(&NPart);
        if (SUCCEEDED(NHr) && NPart) {
            WHV_PARTITION_PROPERTY NProp{};
            NProp.ProcessorCount = 1;
            NHr = gApi.SetPartitionProperty(NPart, WHvPartitionPropertyCodeProcessorCount, &NProp, sizeof(NProp.ProcessorCount));
            if (SUCCEEDED(NHr)) {
                NProp = {};
                NProp.NestedVirtualization = TRUE;
                NHr = gApi.SetPartitionProperty(NPart, WHvPartitionPropertyCodeNestedVirtualization, &NProp, sizeof(NProp.NestedVirtualization));
            }
            if (SUCCEEDED(NHr)) {
                NProp = {};
                NProp.LocalApicEmulationMode = WHvX64LocalApicEmulationModeXApic;
                NHr = gApi.SetPartitionProperty(NPart, WHvPartitionPropertyCodeLocalApicEmulationMode, &NProp, sizeof(NProp.LocalApicEmulationMode));
            }
            if (SUCCEEDED(NHr)) {
                NHr = gApi.SetupPartition(NPart);
            }
            if (SUCCEEDED(NHr)) {
                NHr = gApi.CreateVirtualProcessor(NPart, 0, 0);
                if (SUCCEEDED(NHr)) {
                    gApi.DeleteVirtualProcessor(NPart, 0);
                }
            }
            gApi.DeletePartition(NPart);
        }
        gProbe.NestedSvmSmokeHr = (int32_t)NHr;
        gProbe.NestedSvmSmokeOk = SUCCEEDED(NHr);
        if (!gProbe.NestedSvmSmokeOk) {
            // Leave flat WHP available; only disable Nested SVM so auto mode falls back cleanly.
            gProbe.SupportsNestedSvm = false;
        }
    }
}

} // namespace

const WhpProbeResult& Probe() {
    std::call_once(gProbeOnce, RunProbeLocked);
    return gProbe;
}

const WhpProbeResult& ProbeWithSmokePartition() {
    (void)Probe();
    std::call_once(gSmokeProbeOnce, RunSmokePartitionLocked);
    return gProbe;
}

const WhpApi* GetApi() {
    const WhpProbeResult& R = Probe();
    if (!R.DllLoaded || !R.RequiredExportsPresent) return nullptr;
    return &gApi;
}

std::string FormatProbeJson(const WhpProbeResult& R) {
    std::ostringstream Out;
    Out << "{\n";
    Out << "  \"available\": " << (R.Available ? "true" : "false") << ",\n";
    Out << "  \"reason\": \"" << JsonEscape(R.Reason) << "\",\n";
    Out << "  \"dll_loaded\": " << (R.DllLoaded ? "true" : "false") << ",\n";
    Out << "  \"required_exports_present\": " << (R.RequiredExportsPresent ? "true" : "false") << ",\n";
    Out << "  \"required_exports_resolved\": " << R.RequiredExportsResolved << ",\n";
    Out << "  \"required_exports_total\": " << R.RequiredExportsTotal << ",\n";
    Out << "  \"has_dirty_bitmap_export\": " << (R.HasDirtyBitmapExport ? "true" : "false") << ",\n";
    Out << "  \"has_vp_state_exports\": " << (R.HasVpStateExports ? "true" : "false") << ",\n";
    Out << "  \"has_legacy_xsave_exports\": " << (R.HasLegacyXsaveExports ? "true" : "false") << ",\n";
    Out << "  \"hypervisor_present\": " << (R.HypervisorPresent ? "true" : "false") << ",\n";
    Out << "  \"features\": \"" << HexU64(R.Features) << "\",\n";
    Out << "  \"extended_vm_exits\": \"" << HexU64(R.ExtendedVmExits) << "\",\n";
    Out << "  \"exception_exit_bitmap\": \"" << HexU64(R.ExceptionExitBitmap) << "\",\n";
    Out << "  \"x64_msr_exit_bitmap\": \"" << HexU64(R.X64MsrExitBitmap) << "\",\n";
    Out << "  \"xsave_features\": \"" << HexU64(R.XsaveFeatures) << "\",\n";
    Out << "  \"perfmon_features\": \"" << HexU64(R.PerfmonFeatures) << "\",\n";
    Out << "  \"processor_features_banks_count\": " << R.ProcessorFeaturesBanksCount << ",\n";
    Out << "  \"processor_features_bank0\": \"" << HexU64(R.ProcessorFeaturesBank0) << "\",\n";
    Out << "  \"processor_features_bank1\": \"" << HexU64(R.ProcessorFeaturesBank1) << "\",\n";
    Out << "  \"processor_vendor\": " << R.ProcessorVendor << ",\n";
    Out << "  \"physical_address_width\": " << R.PhysicalAddressWidth << ",\n";
    Out << "  \"processor_clock_frequency\": " << R.ProcessorClockFrequency << ",\n";
    Out << "  \"supports_rdtsc_exit\": " << (R.SupportsRdtscExit ? "true" : "false") << ",\n";
    Out << "  \"supports_dirty_page_tracking\": " << (R.SupportsDirtyPageTracking ? "true" : "false") << ",\n";
    Out << "  \"supports_xsave_state\": " << (R.SupportsXsaveState ? "true" : "false") << ",\n";
    Out << "  \"supports_lbr\": " << (R.SupportsLbr ? "true" : "false") << ",\n";
    Out << "  \"supports_local_apic_emulation\": " << (R.SupportsLocalApicEmulation ? "true" : "false") << ",\n";
    Out << "  \"supports_nested_virt\": " << (R.SupportsNestedVirt ? "true" : "false") << ",\n";
    Out << "  \"supports_nested_svm\": " << (R.SupportsNestedSvm ? "true" : "false") << ",\n";
    Out << "  \"supports_npt_1gb\": " << (R.SupportsNpt1Gb ? "true" : "false") << ",\n";
    Out << "  \"nested_svm_smoke_ok\": " << (R.NestedSvmSmokeOk ? "true" : "false") << ",\n";
    Out << "  \"nested_svm_smoke_hr\": \"" << HexU32((uint32_t)R.NestedSvmSmokeHr) << "\",\n";
    Out << "  \"smoke_partition_ok\": " << (R.SmokePartitionOk ? "true" : "false") << ",\n";
    Out << "  \"smoke_partition_hr\": \"" << HexU32((uint32_t)R.SmokePartitionHr) << "\"\n";
    Out << "}\n";
    return Out.str();
}

const char* BackendModeName(BackendMode M) {
    switch (M) {
    case BackendMode::Unicorn: return "unicorn";
    case BackendMode::Auto:    return "auto";
    case BackendMode::Whp:     return "whp";
    }
    return "unicorn";
}

bool ParseBackendMode(const char* Str, BackendMode& Out) {
    if (!Str || Str[0] == '\0') return false;
    if (std::strcmp(Str, "unicorn") == 0) {
        Out = BackendMode::Unicorn;
        return true;
    }
    if (std::strcmp(Str, "auto") == 0) {
        Out = BackendMode::Auto;
        return true;
    }
    if (std::strcmp(Str, "whp") == 0) {
        Out = BackendMode::Whp;
        return true;
    }
    return false;
}

const char* NestedVirtPolicyName(NestedVirtPolicy P) noexcept {
    switch (P) {
    case NestedVirtPolicy::Auto: return "auto";
    case NestedVirtPolicy::On:   return "on";
    case NestedVirtPolicy::Off:  return "off";
    }
    return "auto";
}

bool ParseNestedVirtPolicy(const char* Str, NestedVirtPolicy& Out) noexcept {
    if (!Str || Str[0] == '\0') return false;
    if (std::strcmp(Str, "auto") == 0) {
        Out = NestedVirtPolicy::Auto;
        return true;
    }
    if (std::strcmp(Str, "on") == 0) {
        Out = NestedVirtPolicy::On;
        return true;
    }
    if (std::strcmp(Str, "off") == 0) {
        Out = NestedVirtPolicy::Off;
        return true;
    }
    return false;
}

BackendSelection ResolveBackendSelection(
    BackendMode Requested,
    const BackendFlagRequirements& Flags,
    const WhpProbeResult& ProbeResult,
    bool WhpExecutionImplemented)
{
    BackendSelection Sel{};
    Sel.Requested = Requested;
    Sel.WhpAvailable = ProbeResult.Available;
    Sel.WhpProbeReason = ProbeResult.Reason;
    Sel.Switches = 0;

    if (Requested == BackendMode::Unicorn) {
        Sel.Ok = true;
        Sel.Active = BackendMode::Unicorn;
        Sel.EnableFastTcg = Flags.ExplicitFastTcg && !Flags.ExplicitNoFastTcg;
        return Sel;
    }

    const char* IncompatFlag = FindWhpIncompatibleFlag(Flags, ProbeResult);
    const bool BlockHookFlag = HasBlockHookOrInspectFlag(Flags);

    if (Requested == BackendMode::Whp) {
        if (IncompatFlag) {
            Sel.Ok = false;
            Sel.ErrorMessage = std::string("Backend 'whp' is incompatible with flag ") + IncompatFlag;
            return Sel;
        }
        if (!ProbeResult.Available) {
            Sel.Ok = false;
            Sel.ErrorMessage = "Backend 'whp' is unavailable on this host: " + ProbeResult.Reason;
            return Sel;
        }
        if (!WhpExecutionImplemented) {
            Sel.Ok = false;
            Sel.ErrorMessage = "Backend 'whp' execution engine is not yet implemented (Phase D); use --backend auto or --backend unicorn";
            return Sel;
        }
        if (Flags.RequestedNested == NestedVirtPolicy::On && !ProbeResult.SupportsNestedSvm) {
            Sel.Ok = false;
            Sel.ErrorMessage = "Option '--whp-nested on' requires AMD Nested SVM support in WHP";
            return Sel;
        }
        Sel.Ok = true;
        Sel.Active = BackendMode::Whp;
        Sel.EnableFastTcg = false;
        return Sel;
    }

    // BackendMode::Auto
    Sel.Ok = true;
    if (IncompatFlag) {
        Sel.Active = BackendMode::Unicorn;
        Sel.FallbackReason = std::string("flag_requires_unicorn:") + IncompatFlag;
    } else if (!ProbeResult.Available) {
        Sel.Active = BackendMode::Unicorn;
        Sel.FallbackReason = "whp_unavailable:" + ProbeResult.Reason;
    } else if (!WhpExecutionImplemented) {
        Sel.Active = BackendMode::Unicorn;
        Sel.FallbackReason = "whp_backend_pending_phase_d";
    } else {
        Sel.Active = BackendMode::Whp;
    }

    if (Sel.Active == BackendMode::Unicorn) {
        Sel.EnableFastTcg = !Flags.ExplicitNoFastTcg && (Flags.ExplicitFastTcg || !BlockHookFlag);
    } else {
        Sel.EnableFastTcg = false;
    }
    return Sel;
}

} // namespace WhpDynLoad
