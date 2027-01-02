#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace KevlarTelemetry {

struct TransparentStringHash {
    using is_transparent = void;
    size_t operator()(std::string_view Sv) const noexcept { return std::hash<std::string_view>{}(Sv); }
    size_t operator()(const std::string& S) const noexcept { return std::hash<std::string_view>{}(S); }
    size_t operator()(const char* S) const noexcept { return std::hash<std::string_view>{}(S ? S : ""); }
};

struct KstructKey {
    std::string StructName;
    uint64_t Offset = 0;
    uint32_t Size = 0;
    bool IsWrite = false;
};

struct KstructKeyView {
    std::string_view StructName;
    uint64_t Offset = 0;
    uint32_t Size = 0;
    bool IsWrite = false;
};

struct KstructKeyHash {
    using is_transparent = void;
    static size_t Mix(std::string_view Name, uint64_t Offset, uint32_t Size, bool IsWrite) noexcept {
        size_t H = std::hash<std::string_view>{}(Name);
        auto Combine = [&](size_t V) {
            H ^= V + 0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
        };
        Combine(std::hash<uint64_t>{}(Offset));
        Combine((size_t)Size ^ (IsWrite ? 0x100000000ULL : 0ULL));
        return H;
    }
    size_t operator()(const KstructKey& K) const noexcept { return Mix(K.StructName, K.Offset, K.Size, K.IsWrite); }
    size_t operator()(const KstructKeyView& K) const noexcept { return Mix(K.StructName, K.Offset, K.Size, K.IsWrite); }
};

struct KstructKeyEq {
    using is_transparent = void;
    bool operator()(const KstructKey& A, const KstructKey& B) const noexcept {
        return A.Offset == B.Offset && A.Size == B.Size && A.IsWrite == B.IsWrite && A.StructName == B.StructName;
    }
    bool operator()(const KstructKey& A, const KstructKeyView& B) const noexcept {
        return A.Offset == B.Offset && A.Size == B.Size && A.IsWrite == B.IsWrite && A.StructName == B.StructName;
    }
    bool operator()(const KstructKeyView& A, const KstructKey& B) const noexcept {
        return A.Offset == B.Offset && A.Size == B.Size && A.IsWrite == B.IsWrite && A.StructName == B.StructName;
    }
};

struct ApiRecord {
    uint64_t Count = 0, FirstCallerRva = 0;
    bool IsStub = false;
    std::array<std::pair<uint64_t, uint64_t>, 16> CallerCounts{};
    uint8_t CallerCount = 0;
};
struct CpuidRecord { uint32_t Leaf = 0, SubLeaf = 0; uint64_t CallerRva = 0; uint32_t Eax = 0, Ebx = 0, Ecx = 0, Edx = 0; };
struct RdmsrRecord { uint32_t Msr = 0; uint64_t CallerRva = 0; };
struct DeviceRecord { uint64_t UcAddr = 0; std::string Name; uint32_t DeviceType = 0; };
struct CallbackRecord { std::string Kind; uint64_t CallbackAddr = 0, CallbackRva = 0, CallerRva = 0; std::string Detail; };
struct BbRingEntry { uint64_t Rip = 0, Rva = 0; uint32_t Size = 0; };
struct KstructAccessRecord { std::string StructName; uint64_t Offset = 0; uint32_t Size = 0; bool IsWrite = false; uint64_t Count = 0, LastValue = 0, FirstCallerRva = 0; };
struct MmCopyRecord { bool IsPhysical = false; uint64_t SourceAddr = 0, TargetAddr = 0, Size = 0, BytesTransferred = 0, CallerRva = 0; uint32_t Status = 0; };

struct WhpExitStats {
    double InitSeconds = 0.0;
    uint64_t MemSentinel = 0;
    uint64_t MemSysmod = 0;
    uint64_t MemOther = 0;
    uint64_t FastSentinel = 0;
    uint64_t FastSysmod = 0;
    uint64_t Cpuid = 0;
    uint64_t Rdtsc = 0;
    uint64_t Msr = 0;
    uint64_t IoPort = 0;
    uint64_t Exception = 0;
    uint64_t Canceled = 0;
    uint64_t NestedCr3 = 0;
    uint64_t NestedInvlpg = 0;
    uint64_t NestedCr8 = 0;
    uint64_t NestedCr0Cr4 = 0;
    uint64_t NestedDr = 0;
    uint64_t NestedNpf = 0;
    uint64_t NestedVmexitOther = 0;
};

struct BackendTelemetry {
    std::string Requested = "auto";
    std::string Active = "unicorn";
    bool WhpAvailable = false;
    bool WhpNestedSvm = false;
    std::string WhpProbeReason = "not_probed";
    std::string FallbackReason;
    bool FastTcg = false;
    uint64_t Switches = 0;
    WhpExitStats WhpExits;
};

enum class WhpExitCounter : uint8_t {
    MemSentinel = 0,
    MemSysmod,
    MemOther,
    FastSentinel,
    FastSysmod,
    Cpuid,
    Rdtsc,
    Msr,
    IoPort,
    Exception,
    Canceled,
    NestedCr3,
    NestedInvlpg,
    NestedCr8,
    NestedCr0Cr4,
    NestedDr,
    NestedNpf,
    NestedVmexitOther,
};

struct ReplayDirtyTelemetry {
    uint64_t Checkpoints = 0;
    uint64_t Restores = 0;
    uint64_t PagesRestored = 0;
    uint64_t BytesRestored = 0;
    uint64_t ForkedPages = 0;
    uint64_t TrackedPages = 0;
};

struct IoctlReplayRecord {
    std::string Op, OutputHeadHex, OutputFullHex;
    uint32_t IoctlCode = 0, Status = 0, OutputU32 = 0, ActionType = 0, Rights = 0;
    uint64_t Information = 0, BufferUcAddr = 0;
    double ElapsedMs = 0.0;
    bool TimedOut = false, UsedSyntheticDevice = false, InPlace = false, XxteaFramed = false, HasOutputU32 = false, HasClassifyResult = false;
};

struct OsVersionConfig {
    uint32_t Major = 10;
    uint32_t Minor = 0;
    uint32_t Build = 26100;
    uint32_t Ubr = 0;
    uint32_t ProductType = 1;
    uint16_t SuiteMask = 0x0100;
    bool Overridden = false;
};

struct ProfileConfig {
    bool Loaded = false, HypervisorPresent = false;
    uint32_t HypervisorPresentSet = 0;
    std::string Path, Name, CpuVendor, CpuBrand, HypervisorVendor, SmbiosManufacturer, SmbiosProduct;
    std::string BiosVendor, BiosVersion, BiosDate, SmbiosVersion, SmbiosSerial, BaseBoardProduct, BaseBoardSerial;
    OsVersionConfig Os;
    std::map<uint32_t, std::array<uint32_t, 4>> CpuidLeaves;
    std::map<uint64_t, std::array<uint32_t, 4>> CpuidSubLeaves;
};

struct TimingModelConfig {
    bool Loaded = false;
    std::string Path, ProfileName;
    double CpuidCyclesMean = 100.0, CpuidCyclesStd = 15.0, RdtscDeltaMean = 35.0, RdtscDeltaStd = 15.0;
    double TscHz = 0.0, QpcHz = 0.0, TscToQpcRatio = 0.0;
};

struct State {
    std::mutex Lock;
    std::string DriverPath, StopReason = "completed";
    uint64_t DriverBase = 0, DriverEntryRva = 0, DriverEntryStatus = 0;
    std::atomic<uint64_t> TotalBlocks{0}, TotalInsns{0};
    bool DriverEntryCompleted = false, DriverUnloadExecuted = false, HasFinalRegs = false;
    uint64_t DriverUnloadAddr = 0;
    double ElapsedSeconds = 0.0;
    double DriverEntryElapsedSeconds = 0.0;
    uint32_t SehCount = 0;
    std::atomic<uint32_t> AtomicSehCount{0};
    std::atomic<uint64_t> HostStepSimdCount{0};
    std::atomic<uint32_t> CpuidProbeCount{0};
    std::atomic<uint32_t> RdmsrProbeCount{0};
    std::atomic<uint64_t> ProfileVersion{1};
    std::atomic<uint64_t> TimingModelVersion{1};
    std::shared_ptr<const ProfileConfig> ProfilePtr = std::make_shared<const ProfileConfig>();
    std::shared_ptr<const TimingModelConfig> TimingModelPtr = std::make_shared<const TimingModelConfig>();
    ProfileConfig Profile;
    TimingModelConfig TimingModel;
    std::unordered_map<std::string, ApiRecord, TransparentStringHash, std::equal_to<>> ResolvedApis;
    std::unordered_map<std::string, uint64_t, TransparentStringHash, std::equal_to<>> UnimplementedStubs;
    std::vector<CpuidRecord> CpuidProbes;
    std::vector<RdmsrRecord> RdmsrProbes;
    std::vector<DeviceRecord> Devices;
    std::vector<uint64_t> FltFilters, ObCallbacks;
    std::array<uint64_t, 28> MajorFunctions{};
    std::vector<CallbackRecord> Callbacks;
    std::vector<std::string> VfsPaths, VregPaths;
    std::vector<IoctlReplayRecord> IoctlReplays;
    std::vector<BbRingEntry> BbRing;
    size_t BbRingWriteIdx = 0;
    std::array<uint64_t, 18> FinalRegs{};
    std::unordered_map<KstructKey, KstructAccessRecord, KstructKeyHash, KstructKeyEq> KstructAccesses;
    std::vector<MmCopyRecord> MmCopyRecords;
    BackendTelemetry Backend;
    ReplayDirtyTelemetry ReplayDirty;
    double WhpInitSeconds = 0.0;
    std::atomic<uint64_t> WhpMemSentinel{0};
    std::atomic<uint64_t> WhpMemSysmod{0};
    std::atomic<uint64_t> WhpMemOther{0};
    std::atomic<uint64_t> WhpFastSentinel{0};
    std::atomic<uint64_t> WhpFastSysmod{0};
    std::atomic<uint64_t> WhpCpuid{0};
    std::atomic<uint64_t> WhpRdtsc{0};
    std::atomic<uint64_t> WhpMsr{0};
    std::atomic<uint64_t> WhpIoPort{0};
    std::atomic<uint64_t> WhpException{0};
    std::atomic<uint64_t> WhpCanceled{0};
    std::atomic<uint64_t> WhpNestedCr3{0};
    std::atomic<uint64_t> WhpNestedInvlpg{0};
    std::atomic<uint64_t> WhpNestedCr8{0};
    std::atomic<uint64_t> WhpNestedCr0Cr4{0};
    std::atomic<uint64_t> WhpNestedDr{0};
    std::atomic<uint64_t> WhpNestedNpf{0};
    std::atomic<uint64_t> WhpNestedVmexitOther{0};
};

struct SysinfoModuleRecord { std::string Name; uint64_t UcBase = 0, Size = 0; };

State& Get();
void Reset();
std::string WideToUtf8(const std::wstring& W);

OsVersionConfig GetEffectiveOsVersion();
ProfileConfig GetProfileSnapshot();
TimingModelConfig GetTimingModelSnapshot();
const ProfileConfig& GetProfileRef();
const TimingModelConfig& GetTimingModelRef();
void SetDriverMeta(const std::string& DriverPath, uint64_t DriverBase, uint64_t DriverEntryRva);
std::string GetDriverPathSnapshot();
void SetDriverEntryResult(bool Completed, uint64_t Status);
void GetDriverEntryResult(bool& OutCompleted, uint64_t& OutStatus);
void SetDriverUnloadAddr(uint64_t UnloadAddr);
void SetDriverUnloadInfo(uint64_t UnloadAddr, bool Executed);
bool IsDriverUnloadExecuted();
void SetMajorFunctions(const std::array<uint64_t, 28>& MajorFns);
void SetRunOutcome(double ElapsedSeconds, const std::string& StopReason);
void SetDriverEntryElapsedSeconds(double ElapsedSeconds);
double GetElapsedSeconds();

void RecordApi(const char* Name, uint64_t CallerRva, bool IsStub);
void RecordCpuid(uint32_t Leaf, uint32_t SubLeaf, uint64_t CallerRva, uint32_t Eax, uint32_t Ebx, uint32_t Ecx, uint32_t Edx);
void RecordRdmsr(uint32_t Msr, uint64_t CallerRva);
void RecordDevice(uint64_t UcAddr, const std::wstring& Name, uint32_t DeviceType);
void RecordFltFilter(uint64_t UcAddr);
void RecordObCallback(uint64_t Handle);
void RecordCallback(const char* Kind, uint64_t CallbackAddr, uint64_t CallerRva, const std::string& Detail = {});
void RecordVfsPath(const std::wstring& Path);
void RecordVregPath(const std::wstring& Path);
void RecordSeh();
void UndoLastSeh();
void RecordHostStepSimd();
void RecordIoctlReplay(const IoctlReplayRecord& Rec);
void RecordBb(uint64_t Rip, uint64_t Rva, uint32_t Size, uint32_t Capacity);
void RecordBbBatch(const BbRingEntry* Entries, size_t Count, uint32_t Capacity);
void RecordFinalRegs(const std::array<uint64_t, 18>& Regs);
void RecordKstructAccess(const char* StructName, uint64_t Offset, uint32_t Size, bool IsWrite, uint64_t Value, uint64_t CallerRva);
void RecordMmCopyMemory(bool IsPhysical, uint64_t SourceAddr, uint64_t TargetAddr, uint64_t Size, uint64_t BytesTransferred, uint32_t Status, uint64_t CallerRva);
void SetBackendInfo(const BackendTelemetry& Info);
void SetBackendActive(const std::string& Active, const std::string& FallbackReason = {});
void SetWhpNestedSvm(bool Active);
void IncrementBackendSwitches();
void SetWhpInitSeconds(double InitSeconds);
void RecordWhpExit(WhpExitCounter Counter) noexcept;
void SetReplayDirtyStats(const ReplayDirtyTelemetry& Stats);

namespace detail {
std::string JsonEscape(const std::string& In);
void WriteExtendedSummaryFields(std::ostream& Out, const State& S);
} // namespace detail

bool LoadProfileJson(const std::string& Path);
bool LoadTimingModelJson(const std::string& Path);
bool WriteSummaryJson(const std::string& Path);
bool WriteKstructProfileJson(const std::string& Path);
bool WriteSysinfoDumpJson(const std::string& Path, const std::vector<SysinfoModuleRecord>& MappedMods, size_t LdrModuleCount);

} // namespace KevlarTelemetry
