#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace KevlarTelemetry {

struct ApiRecord { uint64_t Count = 0, FirstCallerRva = 0; bool IsStub = false; std::map<uint64_t, uint64_t> CallerCounts; };
struct CpuidRecord { uint32_t Leaf = 0, SubLeaf = 0; uint64_t CallerRva = 0; uint32_t Eax = 0, Ebx = 0, Ecx = 0, Edx = 0; };
struct RdmsrRecord { uint32_t Msr = 0; uint64_t CallerRva = 0; };
struct DeviceRecord { uint64_t UcAddr = 0; std::string Name; uint32_t DeviceType = 0; };
struct CallbackRecord { std::string Kind; uint64_t CallbackAddr = 0, CallbackRva = 0, CallerRva = 0; std::string Detail; };
struct BbRingEntry { uint64_t Rip = 0, Rva = 0; uint32_t Size = 0; };
struct KstructAccessRecord { std::string StructName; uint64_t Offset = 0; uint32_t Size = 0; bool IsWrite = false; uint64_t Count = 0, LastValue = 0, FirstCallerRva = 0; };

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
    uint32_t SehCount = 0;
    std::atomic<uint64_t> HostStepSimdCount{0};
    ProfileConfig Profile;
    TimingModelConfig TimingModel;
    std::map<std::string, ApiRecord> ResolvedApis;
    std::map<std::string, uint64_t> UnimplementedStubs;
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
    std::map<std::string, KstructAccessRecord> KstructAccesses;
};

struct SysinfoModuleRecord { std::string Name; uint64_t UcBase = 0, Size = 0; };

State& Get();
std::string WideToUtf8(const std::wstring& W);

OsVersionConfig GetEffectiveOsVersion();
ProfileConfig GetProfileSnapshot();
TimingModelConfig GetTimingModelSnapshot();
void SetDriverMeta(const std::string& DriverPath, uint64_t DriverBase, uint64_t DriverEntryRva);
std::string GetDriverPathSnapshot();
void SetDriverEntryResult(bool Completed, uint64_t Status);
void GetDriverEntryResult(bool& OutCompleted, uint64_t& OutStatus);
void SetDriverUnloadAddr(uint64_t UnloadAddr);
void SetDriverUnloadInfo(uint64_t UnloadAddr, bool Executed);
bool IsDriverUnloadExecuted();
void SetMajorFunctions(const std::array<uint64_t, 28>& MajorFns);
void SetRunOutcome(double ElapsedSeconds, const std::string& StopReason);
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
void RecordHostStepSimd();
void RecordIoctlReplay(const IoctlReplayRecord& Rec);
void RecordBb(uint64_t Rip, uint64_t Rva, uint32_t Size, uint32_t Capacity);
void RecordFinalRegs(const std::array<uint64_t, 18>& Regs);
void RecordKstructAccess(const char* StructName, uint64_t Offset, uint32_t Size, bool IsWrite, uint64_t Value, uint64_t CallerRva);

namespace detail {
std::string JsonEscape(const std::string& In);
} // namespace detail

bool LoadProfileJson(const std::string& Path);
bool LoadTimingModelJson(const std::string& Path);
bool WriteSummaryJson(const std::string& Path);
bool WriteKstructProfileJson(const std::string& Path);
bool WriteSysinfoDumpJson(const std::string& Path, const std::vector<SysinfoModuleRecord>& MappedMods, size_t LdrModuleCount);

} // namespace KevlarTelemetry
