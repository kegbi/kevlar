#pragma once

#include <windows.h>
#include <WinHvPlatformDefs.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace WhpDynLoad {

struct WhpApi {
    // Required exports (15)
    HRESULT(WINAPI* GetCapability)(
        WHV_CAPABILITY_CODE CapabilityCode,
        VOID* CapabilityBuffer,
        UINT32 CapabilityBufferSizeInBytes,
        UINT32* WrittenSizeInBytes) = nullptr;
    HRESULT(WINAPI* CreatePartition)(WHV_PARTITION_HANDLE* Partition) = nullptr;
    HRESULT(WINAPI* SetupPartition)(WHV_PARTITION_HANDLE Partition) = nullptr;
    HRESULT(WINAPI* DeletePartition)(WHV_PARTITION_HANDLE Partition) = nullptr;
    HRESULT(WINAPI* GetPartitionProperty)(
        WHV_PARTITION_HANDLE Partition,
        WHV_PARTITION_PROPERTY_CODE PropertyCode,
        VOID* PropertyBuffer,
        UINT32 PropertyBufferSizeInBytes,
        UINT32* WrittenSizeInBytes) = nullptr;
    HRESULT(WINAPI* SetPartitionProperty)(
        WHV_PARTITION_HANDLE Partition,
        WHV_PARTITION_PROPERTY_CODE PropertyCode,
        const VOID* PropertyBuffer,
        UINT32 PropertyBufferSizeInBytes) = nullptr;
    HRESULT(WINAPI* MapGpaRange)(
        WHV_PARTITION_HANDLE Partition,
        VOID* SourceAddress,
        WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
        UINT64 SizeInBytes,
        WHV_MAP_GPA_RANGE_FLAGS Flags) = nullptr;
    HRESULT(WINAPI* UnmapGpaRange)(
        WHV_PARTITION_HANDLE Partition,
        WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
        UINT64 SizeInBytes) = nullptr;
    HRESULT(WINAPI* TranslateGva)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        WHV_GUEST_VIRTUAL_ADDRESS Gva,
        WHV_TRANSLATE_GVA_FLAGS TranslateFlags,
        WHV_TRANSLATE_GVA_RESULT* TranslationResult,
        WHV_GUEST_PHYSICAL_ADDRESS* Gpa) = nullptr;
    HRESULT(WINAPI* CreateVirtualProcessor)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        UINT32 Flags) = nullptr;
    HRESULT(WINAPI* DeleteVirtualProcessor)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex) = nullptr;
    HRESULT(WINAPI* RunVirtualProcessor)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        VOID* ExitContext,
        UINT32 ExitContextSizeInBytes) = nullptr;
    HRESULT(WINAPI* CancelRunVirtualProcessor)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        UINT32 Flags) = nullptr;
    HRESULT(WINAPI* GetVirtualProcessorRegisters)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        const WHV_REGISTER_NAME* RegisterNames,
        UINT32 RegisterCount,
        WHV_REGISTER_VALUE* RegisterValues) = nullptr;
    HRESULT(WINAPI* SetVirtualProcessorRegisters)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        const WHV_REGISTER_NAME* RegisterNames,
        UINT32 RegisterCount,
        const WHV_REGISTER_VALUE* RegisterValues) = nullptr;

    // Optional exports (6)
    HRESULT(WINAPI* ResetPartition)(WHV_PARTITION_HANDLE Partition) = nullptr;
    HRESULT(WINAPI* QueryGpaRangeDirtyBitmap)(
        WHV_PARTITION_HANDLE Partition,
        WHV_GUEST_PHYSICAL_ADDRESS GuestAddress,
        UINT64 RangeSizeInBytes,
        UINT64* Bitmap,
        UINT32 BitmapSizeInBytes) = nullptr;
    HRESULT(WINAPI* GetVirtualProcessorState)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        WHV_VIRTUAL_PROCESSOR_STATE_TYPE StateType,
        VOID* Buffer,
        UINT32 BufferSizeInBytes,
        UINT32* BytesWritten) = nullptr;
    HRESULT(WINAPI* SetVirtualProcessorState)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        WHV_VIRTUAL_PROCESSOR_STATE_TYPE StateType,
        const VOID* Buffer,
        UINT32 BufferSizeInBytes) = nullptr;
    HRESULT(WINAPI* GetVirtualProcessorXsaveState)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        VOID* Buffer,
        UINT32 BufferSizeInBytes,
        UINT32* BytesWritten) = nullptr;
    HRESULT(WINAPI* SetVirtualProcessorXsaveState)(
        WHV_PARTITION_HANDLE Partition,
        UINT32 VpIndex,
        const VOID* Buffer,
        UINT32 BufferSizeInBytes) = nullptr;
};

struct WhpProbeResult {
    bool DllLoaded = false;
    bool RequiredExportsPresent = false;
    uint32_t RequiredExportsResolved = 0;
    uint32_t RequiredExportsTotal = 15;
    bool HasDirtyBitmapExport = false;
    bool HasVpStateExports = false;
    bool HasLegacyXsaveExports = false;
    bool HypervisorPresent = false;
    uint64_t Features = 0;
    uint64_t ExtendedVmExits = 0;
    uint64_t ExceptionExitBitmap = 0;
    uint64_t X64MsrExitBitmap = 0;
    uint64_t XsaveFeatures = 0;
    uint64_t PerfmonFeatures = 0;
    uint32_t ProcessorFeaturesBanksCount = 0;
    uint64_t ProcessorFeaturesBank0 = 0;
    uint64_t ProcessorFeaturesBank1 = 0;
    uint32_t ProcessorVendor = 0;
    uint32_t PhysicalAddressWidth = 0;
    uint64_t ProcessorClockFrequency = 0;
    bool SupportsRdtscExit = false;
    bool SupportsDirtyPageTracking = false;
    bool SupportsXsaveState = false;
    bool SupportsLbr = false;
    bool SupportsLocalApicEmulation = false;
    bool SupportsNestedVirt = false;
    bool SupportsNestedSvm = false;
    bool SupportsNpt1Gb = false;
    bool NestedSvmSmokeOk = false;
    int32_t NestedSvmSmokeHr = 0;
    bool SmokePartitionOk = false;
    int32_t SmokePartitionHr = 0;
    bool Available = false;
    std::string Reason;
};

enum class BackendMode {
    Unicorn,
    Auto,
    Whp,
};

enum class NestedVirtPolicy {
    Auto,
    On,
    Off,
};

struct BackendFlagRequirements {
    bool Diag = false;
    bool ModReads = false;
    bool Trace = false;
    bool CheckTrace = false;
    bool AflBitmap = false;
    bool CoverageOut = false;
    bool CoverageBase = false;
    bool BbRing = false;
    bool MaxInsns = false;
    bool ProfileKstruct = false;
    bool WatchDrvWrites = false;
    bool Gdb = false;
    bool TimingModel = false;
    bool HasStopRva = false;
    bool HostStepSimd = false;
    bool ExplicitFastTcg = false;
    bool ExplicitNoFastTcg = false;
    NestedVirtPolicy RequestedNested = NestedVirtPolicy::Auto;
    size_t WatchRvaCount = 0;
};

struct BackendSelection {
    bool Ok = true;
    BackendMode Requested = BackendMode::Unicorn;
    BackendMode Active = BackendMode::Unicorn;
    bool WhpAvailable = false;
    std::string WhpProbeReason;
    std::string FallbackReason;
    std::string ErrorMessage;
    bool EnableFastTcg = false;
    uint64_t Switches = 0;
};

const WhpProbeResult& Probe();
const WhpProbeResult& ProbeWithSmokePartition();
const WhpApi* GetApi();
std::string FormatProbeJson(const WhpProbeResult& R);

const char* BackendModeName(BackendMode M);
bool ParseBackendMode(const char* Str, BackendMode& Out);
const char* NestedVirtPolicyName(NestedVirtPolicy P) noexcept;
bool ParseNestedVirtPolicy(const char* Str, NestedVirtPolicy& Out) noexcept;
BackendSelection ResolveBackendSelection(
    BackendMode Requested,
    const BackendFlagRequirements& Flags,
    const WhpProbeResult& ProbeResult,
    bool WhpExecutionImplemented = false);

} // namespace WhpDynLoad
