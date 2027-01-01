#include "host/config/kevlar_telemetry.h"
#include "host/config/mini_json.h"
#include "api/ps/ci_policy.h"
#include "core/coverage/edge_coverage.h"
#include "core/diagnostics/exec_trace.h"

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace KevlarTelemetry {

namespace {

std::string HexStr(uint64_t V) {
    char Buf[32] = {};
    sprintf_s(Buf, "0x%llx", (unsigned long long)V);
    return std::string(Buf);
}

std::string ToLowerAscii(const std::string& In) {
    std::string Out = In;
    for (char& C : Out) C = (char)std::tolower((unsigned char)C);
    return Out;
}

bool StripUtf8BomAndRead(const std::string& Path, std::string& OutContent) {
    std::ifstream F(Path, std::ios::binary);
    if (!F.is_open()) return false;
    std::ostringstream Ss;
    Ss << F.rdbuf();
    OutContent = Ss.str();
    if (OutContent.size() >= 3 &&
        (unsigned char)OutContent[0] == 0xEF &&
        (unsigned char)OutContent[1] == 0xBB &&
        (unsigned char)OutContent[2] == 0xBF) {
        OutContent.erase(0, 3);
    }
    return true;
}

void ParseCpuidLeavesValue(
    const MiniJson::Value* LeavesVal,
    std::map<uint32_t, std::array<uint32_t, 4>>& OutLeaves,
    std::map<uint64_t, std::array<uint32_t, 4>>& OutSubLeaves)
{
    if (!LeavesVal || !LeavesVal->IsObject()) return;
    for (const auto& [Key, Val] : LeavesVal->ObjVal) {
        if (!Val.IsArray() || Val.ArrVal.size() != 4) continue;
        char* KeyEnd = nullptr;
        unsigned long long LeafVal = strtoull(Key.c_str(), &KeyEnd, 0);
        unsigned long long SubVal = 0;
        bool HasExplicitSub = false;
        bool ValidKey = false;
        if (KeyEnd != Key.c_str()) {
            if (*KeyEnd == '\0') {
                ValidKey = true;
            } else if (*KeyEnd == ':' || *KeyEnd == '_' || *KeyEnd == ',' || *KeyEnd == '/') {
                char* SubEnd = nullptr;
                SubVal = strtoull(KeyEnd + 1, &SubEnd, 0);
                if (SubEnd != (KeyEnd + 1) && *SubEnd == '\0') {
                    ValidKey = true;
                    HasExplicitSub = true;
                }
            }
        }
        if (!ValidKey) continue;
        std::array<uint32_t, 4> Regs{ 0, 0, 0, 0 };
        bool Ok = true;
        for (size_t I = 0; I < 4; ++I) {
            uint64_t Num = 0;
            if (!Val.ArrVal[I].TryGetU64(Num)) { Ok = false; break; }
            Regs[I] = (uint32_t)Num;
        }
        if (!Ok) continue;
        uint64_t Composite = (((uint64_t)(uint32_t)LeafVal) << 32) | (uint64_t)(uint32_t)SubVal;
        OutSubLeaves[Composite] = Regs;
        if (!HasExplicitSub || SubVal == 0) {
            OutLeaves[(uint32_t)LeafVal] = Regs;
        }
    }
}

void PushUniquePath(std::vector<std::string>& Vec, const std::wstring& Path) {
    if (Path.empty() || Vec.size() >= 256) return;
    std::string U8 = WideToUtf8(Path);
    for (const auto& Existing : Vec) {
        if (Existing == U8) return;
    }
    Vec.push_back(std::move(U8));
}

} // namespace

State& Get() {
    static State Instance;
    return Instance;
}

void Reset() {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverPath.clear();
    S.StopReason = "completed";
    S.DriverBase = 0;
    S.DriverEntryRva = 0;
    S.DriverEntryStatus = 0;
    S.TotalBlocks.store(0, std::memory_order_relaxed);
    S.TotalInsns.store(0, std::memory_order_relaxed);
    S.DriverEntryCompleted = false;
    S.DriverUnloadExecuted = false;
    S.HasFinalRegs = false;
    S.DriverUnloadAddr = 0;
    S.ElapsedSeconds = 0.0;
    S.DriverEntryElapsedSeconds = 0.0;
    S.WhpInitSeconds = 0.0;
    S.WhpMemSentinel.store(0, std::memory_order_relaxed);
    S.WhpMemSysmod.store(0, std::memory_order_relaxed);
    S.WhpMemOther.store(0, std::memory_order_relaxed);
    S.WhpFastSentinel.store(0, std::memory_order_relaxed);
    S.WhpFastSysmod.store(0, std::memory_order_relaxed);
    S.WhpCpuid.store(0, std::memory_order_relaxed);
    S.WhpRdtsc.store(0, std::memory_order_relaxed);
    S.WhpMsr.store(0, std::memory_order_relaxed);
    S.WhpIoPort.store(0, std::memory_order_relaxed);
    S.WhpException.store(0, std::memory_order_relaxed);
    S.WhpCanceled.store(0, std::memory_order_relaxed);
    S.SehCount = 0;
    S.AtomicSehCount.store(0, std::memory_order_relaxed);
    S.HostStepSimdCount.store(0, std::memory_order_relaxed);
    S.CpuidProbeCount.store(0, std::memory_order_relaxed);
    S.RdmsrProbeCount.store(0, std::memory_order_relaxed);
    S.ResolvedApis.clear();
    S.UnimplementedStubs.clear();
    S.CpuidProbes.clear();
    S.RdmsrProbes.clear();
    S.Devices.clear();
    S.FltFilters.clear();
    S.ObCallbacks.clear();
    S.MajorFunctions.fill(0);
    S.Callbacks.clear();
    S.VfsPaths.clear();
    S.VregPaths.clear();
    S.IoctlReplays.clear();
    S.BbRing.clear();
    S.BbRingWriteIdx = 0;
    S.FinalRegs.fill(0);
    S.KstructAccesses.clear();
    S.MmCopyRecords.clear();
    S.Backend = {};
    S.ReplayDirty = {};
}

std::string WideToUtf8(const std::wstring& W) {
    if (W.empty()) return {};
    int Len = WideCharToMultiByte(CP_UTF8, 0, W.c_str(), (int)W.size(), nullptr, 0, nullptr, nullptr);
    if (Len <= 0) return {};
    std::string Out(Len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, W.c_str(), (int)W.size(), &Out[0], Len, nullptr, nullptr);
    return Out;
}

OsVersionConfig GetEffectiveOsVersion() {
    return GetProfileRef().Os;
}

const ProfileConfig& GetProfileRef() {
    static thread_local std::shared_ptr<const ProfileConfig> TlsPtr;
    static thread_local uint64_t TlsVer = 0;
    auto& S = Get();
    uint64_t Ver = S.ProfileVersion.load(std::memory_order_acquire);
    if (!TlsPtr || TlsVer != Ver) {
        std::lock_guard<std::mutex> G(S.Lock);
        TlsPtr = S.ProfilePtr;
        TlsVer = S.ProfileVersion.load(std::memory_order_relaxed);
    }
    return *TlsPtr;
}

const TimingModelConfig& GetTimingModelRef() {
    static thread_local std::shared_ptr<const TimingModelConfig> TlsPtr;
    static thread_local uint64_t TlsVer = 0;
    auto& S = Get();
    uint64_t Ver = S.TimingModelVersion.load(std::memory_order_acquire);
    if (!TlsPtr || TlsVer != Ver) {
        std::lock_guard<std::mutex> G(S.Lock);
        TlsPtr = S.TimingModelPtr;
        TlsVer = S.TimingModelVersion.load(std::memory_order_relaxed);
    }
    return *TlsPtr;
}

ProfileConfig GetProfileSnapshot() {
    return GetProfileRef();
}

TimingModelConfig GetTimingModelSnapshot() {
    return GetTimingModelRef();
}

void SetDriverMeta(const std::string& DriverPath, uint64_t DriverBase, uint64_t DriverEntryRva) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverPath = DriverPath;
    S.DriverBase = DriverBase;
    S.DriverEntryRva = DriverEntryRva;
}

std::string GetDriverPathSnapshot() {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    return S.DriverPath;
}

void SetDriverEntryResult(bool Completed, uint64_t Status) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverEntryCompleted = Completed;
    S.DriverEntryStatus = Status;
}

void GetDriverEntryResult(bool& OutCompleted, uint64_t& OutStatus) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    OutCompleted = S.DriverEntryCompleted;
    OutStatus = S.DriverEntryStatus;
}

void SetDriverUnloadAddr(uint64_t UnloadAddr) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverUnloadAddr = UnloadAddr;
}

void SetDriverUnloadInfo(uint64_t UnloadAddr, bool Executed) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverUnloadAddr = UnloadAddr;
    S.DriverUnloadExecuted = Executed;
}

bool IsDriverUnloadExecuted() {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    return S.DriverUnloadExecuted;
}

void SetMajorFunctions(const std::array<uint64_t, 28>& MajorFns) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.MajorFunctions = MajorFns;
}

void SetRunOutcome(double ElapsedSeconds, const std::string& StopReason) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.ElapsedSeconds = ElapsedSeconds;
    S.StopReason = StopReason;
}

void SetDriverEntryElapsedSeconds(double ElapsedSeconds) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.DriverEntryElapsedSeconds = ElapsedSeconds;
}

double GetElapsedSeconds() {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    return S.ElapsedSeconds;
}

void RecordApi(const char* Name, uint64_t CallerRva, bool IsStub) {
    if (!Name || !Name[0]) return;
    auto& S = Get();
    std::string_view NameSv(Name);
    std::lock_guard<std::mutex> G(S.Lock);
    auto It = S.ResolvedApis.find(NameSv);
    if (It == S.ResolvedApis.end()) {
        It = S.ResolvedApis.emplace(std::string(NameSv), ApiRecord{}).first;
    }
    auto& Rec = It->second;
    if (Rec.Count == 0) Rec.FirstCallerRva = CallerRva;
    Rec.Count++;
    if (CallerRva != 0) {
        bool FoundCaller = false;
        for (uint8_t I = 0; I < Rec.CallerCount; ++I) {
            if (Rec.CallerCounts[I].first == CallerRva) {
                Rec.CallerCounts[I].second++;
                FoundCaller = true;
                break;
            }
        }
        if (!FoundCaller && Rec.CallerCount < Rec.CallerCounts.size()) {
            Rec.CallerCounts[Rec.CallerCount++] = { CallerRva, 1 };
        }
    }
    if (IsStub) {
        Rec.IsStub = true;
        auto StubIt = S.UnimplementedStubs.find(NameSv);
        if (StubIt == S.UnimplementedStubs.end()) {
            S.UnimplementedStubs.emplace(std::string(NameSv), 1);
        } else {
            StubIt->second++;
        }
    }
}

void RecordCpuid(uint32_t Leaf, uint32_t SubLeaf, uint64_t CallerRva, uint32_t Eax, uint32_t Ebx, uint32_t Ecx, uint32_t Edx) {
    auto& S = Get();
    if (S.CpuidProbeCount.load(std::memory_order_relaxed) >= 256) return;
    std::lock_guard<std::mutex> G(S.Lock);
    if (S.CpuidProbes.size() < 256) {
        S.CpuidProbes.push_back({ Leaf, SubLeaf, CallerRva, Eax, Ebx, Ecx, Edx });
        S.CpuidProbeCount.store((uint32_t)S.CpuidProbes.size(), std::memory_order_relaxed);
    }
}

void RecordRdmsr(uint32_t Msr, uint64_t CallerRva) {
    auto& S = Get();
    if (S.RdmsrProbeCount.load(std::memory_order_relaxed) >= 256) return;
    std::lock_guard<std::mutex> G(S.Lock);
    if (S.RdmsrProbes.size() < 256) {
        S.RdmsrProbes.push_back({ Msr, CallerRva });
        S.RdmsrProbeCount.store((uint32_t)S.RdmsrProbes.size(), std::memory_order_relaxed);
    }
}

void RecordDevice(uint64_t UcAddr, const std::wstring& Name, uint32_t DeviceType) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.Devices.push_back({ UcAddr, WideToUtf8(Name), DeviceType });
}

void RecordFltFilter(uint64_t UcAddr) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.FltFilters.push_back(UcAddr);
}

void RecordObCallback(uint64_t Handle) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.ObCallbacks.push_back(Handle);
}

void RecordCallback(const char* Kind, uint64_t CallbackAddr, uint64_t CallerRva, const std::string& Detail) {
    if (!Kind || !Kind[0]) return;
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    uint64_t CallbackRva = (S.DriverBase != 0 && CallbackAddr >= S.DriverBase && CallbackAddr < S.DriverBase + 0x10000000ULL)
        ? (CallbackAddr - S.DriverBase) : 0;
    S.Callbacks.push_back({ Kind, CallbackAddr, CallbackRva, CallerRva, Detail });
}

void RecordVfsPath(const std::wstring& Path) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    PushUniquePath(S.VfsPaths, Path);
}

void RecordVregPath(const std::wstring& Path) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    PushUniquePath(S.VregPaths, Path);
}

void RecordSeh() {
    Get().AtomicSehCount.fetch_add(1, std::memory_order_relaxed);
}

void UndoLastSeh() {
    auto& Counter = Get().AtomicSehCount;
    uint32_t Cur = Counter.load(std::memory_order_relaxed);
    while (Cur > 0 && !Counter.compare_exchange_weak(Cur, Cur - 1, std::memory_order_relaxed)) {
    }
}

void RecordHostStepSimd() {
    Get().HostStepSimdCount.fetch_add(1, std::memory_order_relaxed);
}

void RecordIoctlReplay(const IoctlReplayRecord& Rec) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.IoctlReplays.push_back(Rec);
}

void RecordBb(uint64_t Rip, uint64_t Rva, uint32_t Size, uint32_t Capacity) {
    if (Capacity == 0) return;
    BbRingEntry Entry{ Rip, Rva, Size };
    RecordBbBatch(&Entry, 1, Capacity);
}

void RecordBbBatch(const BbRingEntry* Entries, size_t Count, uint32_t Capacity) {
    if (Capacity == 0 || !Entries || Count == 0) return;
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    size_t StartIdx = (Count > Capacity) ? (Count - Capacity) : 0;
    for (size_t I = StartIdx; I < Count; ++I) {
        if (S.BbRing.size() < Capacity) S.BbRing.push_back(Entries[I]);
        else S.BbRing[S.BbRingWriteIdx % Capacity] = Entries[I];
        S.BbRingWriteIdx++;
    }
}

void RecordFinalRegs(const std::array<uint64_t, 18>& Regs) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.HasFinalRegs = true;
    S.FinalRegs = Regs;
}

void RecordKstructAccess(const char* StructName, uint64_t Offset, uint32_t Size, bool IsWrite, uint64_t Value, uint64_t CallerRva) {
    if (!StructName) return;
    auto& S = Get();
    KstructKeyView KeyView{ StructName, Offset, Size, IsWrite };
    std::lock_guard<std::mutex> G(S.Lock);
    auto It = S.KstructAccesses.find(KeyView);
    if (It == S.KstructAccesses.end()) {
        if (S.KstructAccesses.size() >= 4096) return;
        KstructKey OwnedKey{ StructName, Offset, Size, IsWrite };
        KstructAccessRecord Rec;
        Rec.StructName = OwnedKey.StructName;
        Rec.Offset = Offset;
        Rec.Size = Size;
        Rec.IsWrite = IsWrite;
        Rec.Count = 1;
        Rec.LastValue = Value;
        Rec.FirstCallerRva = CallerRva;
        S.KstructAccesses.emplace(std::move(OwnedKey), std::move(Rec));
    } else {
        It->second.Count++;
        It->second.LastValue = Value;
    }
}

namespace detail {

std::string JsonEscape(const std::string& In) {
    return MiniJson::EscapeString(In);
}

} // namespace detail

bool LoadProfileJson(const std::string& Path) {
    std::string Json;
    if (!StripUtf8BomAndRead(Path, Json)) return false;

    MiniJson::Value Root;
    std::string Err;
    if (!MiniJson::Parse(Json, Root, &Err) || !Root.IsObject()) {
        fprintf(stderr, "Profile JSON parse error (%s): %s\n", Path.c_str(), Err.empty() ? "root must be an object" : Err.c_str());
        return false;
    }

    auto FindObj = [](const MiniJson::Value& Base, const char* Key) -> const MiniJson::Value* {
        const MiniJson::Value* V = Base.Find(Key);
        return (V && V->IsObject()) ? V : nullptr;
    };

    const MiniJson::Value* CpuObj = FindObj(Root, "cpu");
    const MiniJson::Value* CpuSrc = CpuObj ? CpuObj : &Root;
    const MiniJson::Value* OsObj = FindObj(Root, "os");
    const MiniJson::Value* FwObj = FindObj(Root, "firmware");
    const MiniJson::Value* FwSrc = FwObj ? FwObj : &Root;
    const MiniJson::Value* SmbiosObj = FindObj(*FwSrc, "smbios_parsed");
    const MiniJson::Value* SmbSrc = SmbiosObj ? SmbiosObj : FwSrc;

    auto PickType = [&](const char* ShortKey, const char* LongKey) -> const MiniJson::Value* {
        const MiniJson::Value* V = FindObj(*SmbSrc, ShortKey);
        if (!V) V = FindObj(*FwSrc, LongKey);
        if (!V) V = FindObj(Root, LongKey);
        return V;
    };
    const MiniJson::Value* Type0Obj = PickType("type0", "smbios_type0");
    const MiniJson::Value* Type1Obj = PickType("type1", "smbios_type1");
    const MiniJson::Value* Type2Obj = PickType("type2", "smbios_type2");

    ProfileConfig Prof;
    Prof.Loaded = true;
    Prof.Path = Path;
    Prof.Name = Root.GetString("profile_id");
    if (Prof.Name.empty()) Prof.Name = Root.GetString("id");
    if (Prof.Name.empty()) Prof.Name = Root.GetString("name");

    Prof.CpuVendor = CpuSrc->GetString("vendor");
    if (Prof.CpuVendor.empty()) Prof.CpuVendor = CpuSrc->GetString("vendor_id");
    if (Prof.CpuVendor.empty()) Prof.CpuVendor = Root.GetString("cpu_vendor");

    Prof.CpuBrand = CpuSrc->GetString("model");
    if (Prof.CpuBrand.empty()) Prof.CpuBrand = CpuSrc->GetString("brand");
    if (Prof.CpuBrand.empty()) Prof.CpuBrand = CpuSrc->GetString("brand_string");
    if (Prof.CpuBrand.empty()) Prof.CpuBrand = Root.GetString("cpu_brand");

    bool FoundHv = false;
    bool Hv = CpuSrc->GetBoolOrInt("hypervisor_present", false, FoundHv);
    if (!FoundHv) Hv = CpuSrc->GetBoolOrInt("hypervisor_bit", false, FoundHv);
    if (!FoundHv) Hv = Root.GetBoolOrInt("hypervisor_present", false, FoundHv);
    if (!FoundHv) Hv = Root.GetBoolOrInt("hypervisor_bit", false, FoundHv);
    if (FoundHv) {
        Prof.HypervisorPresentSet = 1;
        Prof.HypervisorPresent = Hv;
    }

    Prof.HypervisorVendor = CpuSrc->GetString("hypervisor_vendor");
    if (Prof.HypervisorVendor.empty()) Prof.HypervisorVendor = Root.GetString("hypervisor_vendor");

    ParseCpuidLeavesValue(CpuSrc->Find("cpuid"), Prof.CpuidLeaves, Prof.CpuidSubLeaves);
    ParseCpuidLeavesValue(CpuSrc->Find("cpuid_extended"), Prof.CpuidLeaves, Prof.CpuidSubLeaves);
    ParseCpuidLeavesValue(Root.Find("cpuid_leaves"), Prof.CpuidLeaves, Prof.CpuidSubLeaves);

    auto PickOsU64 = [&](const char* FlatKey, const char* NestedKey, uint64_t& OutVal) -> bool {
        if (Root.TryGetU64Field(FlatKey, OutVal)) return true;
        if (OsObj && OsObj->TryGetU64Field(NestedKey, OutVal)) return true;
        return false;
    };
    uint64_t Tmp = 0;
    if (PickOsU64("os_major", "major", Tmp)) { Prof.Os.Major = (uint32_t)Tmp; Prof.Os.Overridden = true; }
    if (PickOsU64("os_minor", "minor", Tmp)) { Prof.Os.Minor = (uint32_t)Tmp; Prof.Os.Overridden = true; }
    if (PickOsU64("os_build", "build", Tmp)) { Prof.Os.Build = (uint32_t)Tmp; Prof.Os.Overridden = true; }
    if (PickOsU64("os_ubr", "ubr", Tmp)) { Prof.Os.Ubr = (uint32_t)Tmp; Prof.Os.Overridden = true; }
    if (PickOsU64("product_type", "product_type", Tmp)) { Prof.Os.ProductType = (uint32_t)Tmp; Prof.Os.Overridden = true; }
    if (PickOsU64("suite_mask", "suite_mask", Tmp)) { Prof.Os.SuiteMask = (uint16_t)Tmp; Prof.Os.Overridden = true; }

    Prof.SmbiosManufacturer = FwSrc->GetString("smbios_manufacturer");
    if (Prof.SmbiosManufacturer.empty() && Type1Obj) Prof.SmbiosManufacturer = Type1Obj->GetString("manufacturer");
    if (Prof.SmbiosManufacturer.empty() && Type2Obj) Prof.SmbiosManufacturer = Type2Obj->GetString("manufacturer");
    if (Prof.SmbiosManufacturer.empty()) Prof.SmbiosManufacturer = Root.GetString("smbios_manufacturer");

    Prof.SmbiosProduct = FwSrc->GetString("smbios_product");
    if (Prof.SmbiosProduct.empty() && Type1Obj) Prof.SmbiosProduct = Type1Obj->GetString("product");
    if (Prof.SmbiosProduct.empty() && Type2Obj) Prof.SmbiosProduct = Type2Obj->GetString("product");
    if (Prof.SmbiosProduct.empty()) Prof.SmbiosProduct = Root.GetString("smbios_product");

    auto PickFw = [&](const char* FlatKey, const MiniJson::Value* NestedObj, const char* NestedKey) -> std::string {
        std::string V = FwSrc->GetString(FlatKey);
        if (V.empty() && NestedObj) V = NestedObj->GetString(NestedKey);
        if (V.empty()) V = Root.GetString(FlatKey);
        return V;
    };
    Prof.BiosVendor = PickFw("bios_vendor", Type0Obj, "vendor");
    Prof.BiosVersion = PickFw("bios_version", Type0Obj, "version");
    Prof.BiosDate = PickFw("bios_date", Type0Obj, "release_date");
    if (Prof.BiosDate.empty() && Type0Obj) Prof.BiosDate = Type0Obj->GetString("date");
    Prof.SmbiosVersion = PickFw("smbios_version", Type1Obj, "version");
    Prof.SmbiosSerial = PickFw("smbios_serial", Type1Obj, "serial");
    if (Prof.SmbiosSerial.empty() && Type1Obj) Prof.SmbiosSerial = Type1Obj->GetString("serial_number");
    Prof.BaseBoardProduct = PickFw("baseboard_product", Type2Obj, "product");
    Prof.BaseBoardSerial = PickFw("baseboard_serial", Type2Obj, "serial");
    if (Prof.BaseBoardSerial.empty() && Type2Obj) Prof.BaseBoardSerial = Type2Obj->GetString("serial_number");

    if (const MiniJson::Value* CiObj = FindObj(Root, "ci")) {
        if (!CiPolicy::ApplyConfigObject(*CiObj, /*ResetExisting=*/false)) {
            fprintf(stderr, "Profile JSON invalid \"ci\" section (%s)\n", Path.c_str());
            return false;
        }
    }

    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.ProfilePtr = std::make_shared<const ProfileConfig>(Prof);
    S.Profile = std::move(Prof);
    S.ProfileVersion.fetch_add(1, std::memory_order_release);
    return true;
}

bool LoadTimingModelJson(const std::string& Path) {
    std::string Json;
    if (!StripUtf8BomAndRead(Path, Json)) return false;

    MiniJson::Value Root;
    std::string Err;
    if (!MiniJson::Parse(Json, Root, &Err) || !Root.IsObject()) {
        fprintf(stderr, "Timing model JSON parse error (%s): %s\n", Path.c_str(), Err.empty() ? "root must be an object" : Err.c_str());
        return false;
    }

    std::string DesiredProfile, DesiredPath;
    {
        auto& S = Get();
        std::lock_guard<std::mutex> G(S.Lock);
        DesiredProfile = S.Profile.Name;
        DesiredPath = S.Profile.Path;
    }
    auto NormalizeToken = [](const std::string& In) {
        std::string Out = ToLowerAscii(In);
        for (char& C : Out) if (C == '-') C = '_';
        return Out;
    };
    auto FileStem = [](const std::string& P) {
        size_t Slash = P.find_last_of("\\/");
        std::string Base = (Slash == std::string::npos) ? P : P.substr(Slash + 1);
        size_t Dot = Base.rfind('.');
        return (Dot == std::string::npos) ? Base : Base.substr(0, Dot);
    };
    std::string DesiredNorm = NormalizeToken(DesiredProfile);
    std::string DesiredStemNorm = NormalizeToken(FileStem(DesiredPath));

    const MiniJson::Value* Selected = &Root;
    const MiniJson::Value* ProfilesArr = Root.Find("profiles");
    if (ProfilesArr && ProfilesArr->IsArray() && !ProfilesArr->ArrVal.empty()) {
        const MiniJson::Value* FirstPhysical = nullptr;
        const MiniJson::Value* ExactMatch = nullptr;
        const MiniJson::Value* FirstObj = nullptr;
        for (const auto& Entry : ProfilesArr->ArrVal) {
            if (!Entry.IsObject()) continue;
            if (!FirstObj) FirstObj = &Entry;
            std::string PName = NormalizeToken(Entry.GetString("profile_name"));
            std::string PFileStem = NormalizeToken(FileStem(Entry.GetString("profile_file")));
            std::string Kind = ToLowerAscii(Entry.GetString("kind"));
            if ((!DesiredNorm.empty() && (PName == DesiredNorm || PFileStem == DesiredNorm)) ||
                (!DesiredStemNorm.empty() && (PName == DesiredStemNorm || PFileStem == DesiredStemNorm))) {
                ExactMatch = &Entry;
                break;
            }
            if (!FirstPhysical && (Kind == "measured" || Kind == "physical" || Kind == "modeled")) FirstPhysical = &Entry;
        }
        Selected = ExactMatch ? ExactMatch : (FirstPhysical ? FirstPhysical : (FirstObj ? FirstObj : &Root));
    }

    TimingModelConfig Tm;
    Tm.Loaded = true;
    Tm.Path = Path;
    Tm.ProfileName = Selected->GetString("profile_name");
    if (Tm.ProfileName.empty()) Tm.ProfileName = Selected->GetString("name");

    bool Found = false;
    Tm.CpuidCyclesMean = Selected->GetDouble("cpuid_cycles_mean", 100.0, Found);
    if (!Found) Tm.CpuidCyclesMean = Root.GetDouble("bare_metal_cpuid_mean", 100.0, Found);
    Tm.CpuidCyclesStd = Selected->GetDouble("cpuid_cycles_std", 15.0, Found);
    Tm.RdtscDeltaMean = Selected->GetDouble("rdtsc_delta_mean", 35.0, Found);
    Tm.RdtscDeltaStd = Selected->GetDouble("rdtsc_delta_std", 15.0, Found);
    Tm.TscHz = Selected->GetDouble("tsc_hz", 0.0, Found);
    Tm.QpcHz = Selected->GetDouble("qpc_hz", 0.0, Found);
    Tm.TscToQpcRatio = Selected->GetDouble("tsc_to_qpc_ratio", 0.0, Found);

    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    S.TimingModelPtr = std::make_shared<const TimingModelConfig>(Tm);
    S.TimingModel = std::move(Tm);
    S.TimingModelVersion.fetch_add(1, std::memory_order_release);
    return true;
}

bool WriteSummaryJson(const std::string& Path) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
    if (!Out.is_open()) return false;

    const uint64_t TotalBlocksVal = S.TotalBlocks.load(std::memory_order_relaxed);
    const uint64_t TotalInsnsVal = S.TotalInsns.load(std::memory_order_relaxed);

    Out << "{\n";
    Out << "  \"driver_path\": \"" << detail::JsonEscape(S.DriverPath) << "\",\n";
    Out << "  \"driver_base\": \"" << HexStr(S.DriverBase) << "\",\n";
    Out << "  \"driver_entry_rva\": \"" << HexStr(S.DriverEntryRva) << "\",\n";
    Out << "  \"driver_entry_completed\": " << (S.DriverEntryCompleted ? "true" : "false") << ",\n";
    Out << "  \"driver_entry_status\": \"" << HexStr(S.DriverEntryStatus) << "\",\n";
    Out << "  \"driver_unload_addr\": \"" << HexStr(S.DriverUnloadAddr) << "\",\n";
    Out << "  \"driver_unload_executed\": " << (S.DriverUnloadExecuted ? "true" : "false") << ",\n";
    Out << "  \"stop_reason\": \"" << detail::JsonEscape(S.StopReason) << "\",\n";
    Out << "  \"elapsed_seconds\": " << S.ElapsedSeconds << ",\n";
    Out << "  \"driver_entry_elapsed_seconds\": " << S.DriverEntryElapsedSeconds << ",\n";
    Out << "  \"total_blocks\": " << TotalBlocksVal << ",\n";
    Out << "  \"total_insns\": " << TotalInsnsVal << ",\n";
    Out << "  \"seh_count\": " << S.AtomicSehCount.load(std::memory_order_relaxed) << ",\n";
    Out << "  \"host_step_simd_count\": " << S.HostStepSimdCount.load(std::memory_order_relaxed) << ",\n";

    Out << "  \"profile\": {\n";
    Out << "    \"loaded\": " << (S.Profile.Loaded ? "true" : "false") << ",\n";
    Out << "    \"path\": \"" << detail::JsonEscape(S.Profile.Path) << "\",\n";
    Out << "    \"name\": \"" << detail::JsonEscape(S.Profile.Name) << "\",\n";
    Out << "    \"cpu_vendor\": \"" << detail::JsonEscape(S.Profile.CpuVendor) << "\",\n";
    Out << "    \"cpu_brand\": \"" << detail::JsonEscape(S.Profile.CpuBrand) << "\",\n";
    Out << "    \"hypervisor_present_set\": " << (S.Profile.HypervisorPresentSet ? "true" : "false") << ",\n";
    Out << "    \"hypervisor_present\": " << (S.Profile.HypervisorPresent ? "true" : "false") << ",\n";
    Out << "    \"hypervisor_vendor\": \"" << detail::JsonEscape(S.Profile.HypervisorVendor) << "\",\n";
    Out << "    \"smbios_manufacturer\": \"" << detail::JsonEscape(S.Profile.SmbiosManufacturer) << "\",\n";
    Out << "    \"smbios_product\": \"" << detail::JsonEscape(S.Profile.SmbiosProduct) << "\",\n";
    Out << "    \"os_major\": " << S.Profile.Os.Major << ",\n";
    Out << "    \"os_minor\": " << S.Profile.Os.Minor << ",\n";
    Out << "    \"os_build\": " << S.Profile.Os.Build << ",\n";
    Out << "    \"os_ubr\": " << S.Profile.Os.Ubr << "\n  },\n";

    Out << "  \"timing_model\": {\n";
    Out << "    \"loaded\": " << (S.TimingModel.Loaded ? "true" : "false") << ",\n";
    Out << "    \"path\": \"" << detail::JsonEscape(S.TimingModel.Path) << "\",\n";
    Out << "    \"profile_name\": \"" << detail::JsonEscape(S.TimingModel.ProfileName) << "\",\n";
    Out << "    \"cpuid_cycles_mean\": " << S.TimingModel.CpuidCyclesMean << ",\n";
    Out << "    \"cpuid_cycles_std\": " << S.TimingModel.CpuidCyclesStd << ",\n";
    Out << "    \"rdtsc_delta_mean\": " << S.TimingModel.RdtscDeltaMean << ",\n";
    Out << "    \"rdtsc_delta_std\": " << S.TimingModel.RdtscDeltaStd << "\n  },\n";

    Out << "  \"resolved_apis\": [\n";
    struct HotspotAgg {
        uint64_t Calls = 0;
        std::vector<std::string> Apis;
    };
    std::map<uint64_t, HotspotAgg> HotspotMap;
    std::vector<std::pair<std::string_view, const ApiRecord*>> SortedApis;
    SortedApis.reserve(S.ResolvedApis.size());
    for (const auto& [Name, Rec] : S.ResolvedApis) {
        SortedApis.push_back({ Name, &Rec });
    }
    std::sort(SortedApis.begin(), SortedApis.end(), [](const auto& A, const auto& B) { return A.first < B.first; });
    for (size_t Idx = 0; Idx < SortedApis.size(); ++Idx) {
        const std::string_view Name = SortedApis[Idx].first;
        const ApiRecord& Rec = *SortedApis[Idx].second;
        std::vector<std::pair<uint64_t, uint64_t>> Callers(Rec.CallerCounts.begin(), Rec.CallerCounts.begin() + Rec.CallerCount);
        std::sort(Callers.begin(), Callers.end(), [](const auto& A, const auto& B) {
            return (A.second != B.second) ? (A.second > B.second) : (A.first < B.first);
        });
        for (uint8_t J = 0; J < Rec.CallerCount; ++J) {
            const uint64_t CRva = Rec.CallerCounts[J].first;
            const uint64_t Cnt = Rec.CallerCounts[J].second;
            auto& H = HotspotMap[CRva];
            H.Calls += Cnt;
            if (H.Apis.size() < 8) H.Apis.emplace_back(Name);
        }
        Out << "    {\"name\": \"" << detail::JsonEscape(std::string(Name)) << "\", \"count\": " << Rec.Count
            << ", \"first_caller_rva\": \"" << HexStr(Rec.FirstCallerRva) << "\", \"is_stub\": " << (Rec.IsStub ? "true" : "false")
            << ", \"unique_callers\": " << (size_t)Rec.CallerCount << ", \"top_callers\": [";
        const size_t TopN = (Callers.size() < 5) ? Callers.size() : 5;
        for (size_t J = 0; J < TopN; J++) {
            Out << (J ? ", " : "") << "{\"rva\": \"" << HexStr(Callers[J].first) << "\", \"count\": " << Callers[J].second << "}";
        }
        Out << "]}";
        if (Idx + 1 < SortedApis.size()) Out << ",";
        Out << "\n";
    }
    Out << "  ],\n";

    std::vector<std::pair<uint64_t, HotspotAgg>> Hotspots(HotspotMap.begin(), HotspotMap.end());
    std::sort(Hotspots.begin(), Hotspots.end(), [](const auto& A, const auto& B) {
        return (A.second.Calls != B.second.Calls) ? (A.second.Calls > B.second.Calls) : (A.first < B.first);
    });
    const size_t HsLimit = (Hotspots.size() < 20) ? Hotspots.size() : 20;
    Out << "  \"caller_hotspots\": [\n";
    for (size_t I = 0; I < HsLimit; I++) {
        Out << "    {\"rva\": \"" << HexStr(Hotspots[I].first) << "\", \"calls\": " << Hotspots[I].second.Calls << ", \"apis\": [";
        for (size_t J = 0; J < Hotspots[I].second.Apis.size(); J++) {
            Out << (J ? ", " : "") << "\"" << detail::JsonEscape(Hotspots[I].second.Apis[J]) << "\"";
        }
        Out << "]}" << (I + 1 < HsLimit ? "," : "") << "\n";
    }
    Out << "  ],\n";

    Out << "  \"unimplemented_stubs\": [\n";
    std::vector<std::pair<std::string_view, uint64_t>> SortedStubs;
    SortedStubs.reserve(S.UnimplementedStubs.size());
    for (const auto& [Name, Count] : S.UnimplementedStubs) {
        SortedStubs.push_back({ Name, Count });
    }
    std::sort(SortedStubs.begin(), SortedStubs.end(), [](const auto& A, const auto& B) { return A.first < B.first; });
    for (size_t Idx = 0; Idx < SortedStubs.size(); ++Idx) {
        Out << "    {\"name\": \"" << detail::JsonEscape(std::string(SortedStubs[Idx].first)) << "\", \"count\": " << SortedStubs[Idx].second << "}";
        if (Idx + 1 < SortedStubs.size()) Out << ",";
        Out << "\n";
    }
    Out << "  ],\n";

    Out << "  \"cpuid_probes\": [\n";
    for (size_t I = 0; I < S.CpuidProbes.size(); I++) {
        const auto& C = S.CpuidProbes[I];
        Out << "    {\"leaf\": \"" << HexStr(C.Leaf) << "\", \"subleaf\": \"" << HexStr(C.SubLeaf)
            << "\", \"caller_rva\": \"" << HexStr(C.CallerRva) << "\", \"eax\": \"" << HexStr(C.Eax)
            << "\", \"ebx\": \"" << HexStr(C.Ebx) << "\", \"ecx\": \"" << HexStr(C.Ecx) << "\", \"edx\": \"" << HexStr(C.Edx) << "\"}";
        if (I + 1 < S.CpuidProbes.size()) Out << ",";
        Out << "\n";
    }
    Out << "  ],\n";

    Out << "  \"rdmsr_probes\": [\n";
    for (size_t I = 0; I < S.RdmsrProbes.size(); I++) {
        const auto& R = S.RdmsrProbes[I];
        Out << "    {\"msr\": \"" << HexStr(R.Msr) << "\", \"caller_rva\": \"" << HexStr(R.CallerRva) << "\"}";
        if (I + 1 < S.RdmsrProbes.size()) Out << ",";
        Out << "\n";
    }
    Out << "  ],\n";

    Out << "  \"registrations\": {\n    \"devices\": [\n";
    for (size_t I = 0; I < S.Devices.size(); I++) {
        const auto& D = S.Devices[I];
        Out << "      {\"uc_addr\": \"" << HexStr(D.UcAddr) << "\", \"name\": \"" << detail::JsonEscape(D.Name)
            << "\", \"device_type\": " << D.DeviceType << "}";
        if (I + 1 < S.Devices.size()) Out << ",";
        Out << "\n";
    }
    Out << "    ],\n    \"flt_filters\": [";
    for (size_t I = 0; I < S.FltFilters.size(); I++) Out << (I ? ", " : "") << "\"" << HexStr(S.FltFilters[I]) << "\"";
    Out << "],\n    \"ob_callbacks\": [";
    for (size_t I = 0; I < S.ObCallbacks.size(); I++) Out << (I ? ", " : "") << "\"" << HexStr(S.ObCallbacks[I]) << "\"";
    Out << "],\n    \"major_functions\": [\n";
    for (size_t I = 0, FirstMj = 1; I < S.MajorFunctions.size(); I++) {
        uint64_t Addr = S.MajorFunctions[I];
        if (!Addr) continue;
        uint64_t Rva = (S.DriverBase != 0 && Addr >= S.DriverBase && Addr < S.DriverBase + 0x10000000ULL) ? (Addr - S.DriverBase) : 0;
        if (!FirstMj) Out << ",\n";
        FirstMj = 0;
        Out << "      {\"index\": " << I << ", \"addr\": \"" << HexStr(Addr) << "\", \"rva\": \"" << HexStr(Rva) << "\"}";
        if (I + 1 == S.MajorFunctions.size()) Out << "\n";
    }
    Out << "\n    ],\n    \"callbacks\": [\n";
    for (size_t I = 0; I < S.Callbacks.size(); I++) {
        const auto& Cb = S.Callbacks[I];
        Out << "      {\"kind\": \"" << detail::JsonEscape(Cb.Kind) << "\", \"callback_addr\": \"" << HexStr(Cb.CallbackAddr)
            << "\", \"callback_rva\": \"" << HexStr(Cb.CallbackRva) << "\", \"caller_rva\": \"" << HexStr(Cb.CallerRva)
            << "\", \"detail\": \"" << detail::JsonEscape(Cb.Detail) << "\"}";
        if (I + 1 < S.Callbacks.size()) Out << ",";
        Out << "\n";
    }
    Out << "    ]\n  },\n";

    auto WriteStringArr = [&](const char* Key, const std::vector<std::string>& Vec) {
        Out << "  \"" << Key << "\": [\n";
        for (size_t I = 0; I < Vec.size(); I++) {
            Out << "    \"" << detail::JsonEscape(Vec[I]) << "\"" << (I + 1 < Vec.size() ? "," : "") << "\n";
        }
        Out << "  ],\n";
    };
    WriteStringArr("vfs_paths", S.VfsPaths);
    WriteStringArr("vreg_paths", S.VregPaths);

    Out << "  \"ioctl_replay_results\": [\n";
    for (size_t I = 0; I < S.IoctlReplays.size(); I++) {
        const auto& R = S.IoctlReplays[I];
        Out << "    {\"op\": \"" << detail::JsonEscape(R.Op) << "\", \"ioctl\": \"" << HexStr(R.IoctlCode)
            << "\", \"status\": \"" << HexStr(R.Status) << "\", \"information\": " << R.Information
            << ", \"timed_out\": " << (R.TimedOut ? "true" : "false") << ", \"elapsed_ms\": " << R.ElapsedMs
            << ", \"used_synthetic_device\": " << (R.UsedSyntheticDevice ? "true" : "false")
            << ", \"in_place\": " << (R.InPlace ? "true" : "false")
            << ", \"xxtea_framed\": " << (R.XxteaFramed ? "true" : "false")
            << ", \"buffer_uc_addr\": \"" << HexStr(R.BufferUcAddr) << "\"";
        if (R.HasOutputU32) Out << ", \"output_u32\": \"" << HexStr(R.OutputU32) << "\"";
        if (R.HasClassifyResult) Out << ", \"action_type\": \"" << HexStr(R.ActionType) << "\", \"rights\": \"" << HexStr(R.Rights) << "\"";
        if (!R.OutputHeadHex.empty()) Out << ", \"output_head_hex\": \"" << detail::JsonEscape(R.OutputHeadHex) << "\"";
        if (!R.OutputFullHex.empty()) Out << ", \"output_full_hex\": \"" << detail::JsonEscape(R.OutputFullHex) << "\"";
        Out << "}" << (I + 1 < S.IoctlReplays.size() ? "," : "") << "\n";
    }
    Out << "  ],\n";

    Out << "  \"trailing_blocks\": [\n";
    if (!S.BbRing.empty()) {
        size_t Count = S.BbRing.size();
        size_t Start = (S.BbRingWriteIdx > Count) ? (S.BbRingWriteIdx % Count) : 0;
        for (size_t I = 0; I < Count; I++) {
            const auto& B = S.BbRing[(Start + I) % Count];
            Out << "    {\"rip\": \"" << HexStr(B.Rip) << "\", \"rva\": \"" << HexStr(B.Rva) << "\", \"size\": " << B.Size << "}";
            if (I + 1 < Count) Out << ",";
            Out << "\n";
        }
    }
    Out << "  ],\n  \"final_regs\": ";
    if (S.HasFinalRegs) {
        static const char* RegNames[18] = {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags"
        };
        Out << "{";
        for (size_t I = 0; I < 18; I++) Out << (I ? ", " : "") << "\"" << RegNames[I] << "\": \"" << HexStr(S.FinalRegs[I]) << "\"";
        Out << "}";
    } else {
        Out << "null";
    }
    const auto Cov = EdgeCoverage::GetStats();
    if (Cov.Enabled) {
        Out << ",\n  \"coverage\": {\n";
        Out << "    \"unique_edges\": " << Cov.UniqueEdges << ",\n";
        Out << "    \"total_hits\": " << Cov.TotalHits << ",\n";
        Out << "    \"new_edges\": " << Cov.NewEdges << ",\n";
        Out << "    \"baseline_edges\": " << Cov.BaselineEdges << ",\n";
        Out << "    \"afl_bitmap_nonzero\": " << Cov.AflBitmapNonZero << ",\n";
        Out << "    \"afl_bitmap_path\": \"" << detail::JsonEscape(Cov.AflBitmapPath) << "\",\n";
        Out << "    \"coverage_out_path\": \"" << detail::JsonEscape(Cov.CoverageOutPath) << "\",\n";
        Out << "    \"coverage_base_path\": \"" << detail::JsonEscape(Cov.CoverageBasePath) << "\"\n";
        Out << "  }";
    }
    const auto Div = ExecTrace::GetDivergenceInfo();
    if (Div.Diverged) {
        Out << ",\n  \"trace_divergence\": {\n";
        Out << "    \"step\": " << Div.Step << ",\n";
        Out << "    \"reason\": \"" << detail::JsonEscape(Div.Reason) << "\",\n";
        Out << "    \"expected_rip\": \"" << HexStr(Div.ExpectedRip) << "\",\n";
        Out << "    \"expected_size\": " << Div.ExpectedSize << ",\n";
        Out << "    \"actual_rip\": \"" << HexStr(Div.ActualRip) << "\",\n";
        Out << "    \"actual_size\": " << Div.ActualSize << "\n";
        Out << "  }";
    }
    const auto WatchHits = ExecTrace::GetWatchRvaHits();
    if (!WatchHits.empty()) {
        Out << ",\n  \"watch_rva_hits\": [\n";
        for (size_t I = 0; I < WatchHits.size(); ++I) {
            Out << "    {\"rva\": \"" << HexStr(WatchHits[I].Rva) << "\", \"hits\": " << WatchHits[I].Hits << "}"
                << (I + 1 < WatchHits.size() ? "," : "") << "\n";
        }
        Out << "  ]";
    }
    detail::WriteExtendedSummaryFields(Out, S);
    Out << "\n}\n";
    Out.flush();
    return true;
}

bool WriteKstructProfileJson(const std::string& Path) {
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
    if (!Out.is_open()) return false;
    Out << "{\n  \"driver_path\": \"" << detail::JsonEscape(S.DriverPath) << "\",\n";
    Out << "  \"access_count\": " << S.KstructAccesses.size() << ",\n  \"accesses\": [\n";
    std::vector<std::pair<std::string, const KstructAccessRecord*>> SortedKstruct;
    SortedKstruct.reserve(S.KstructAccesses.size());
    for (const auto& [K, R] : S.KstructAccesses) {
        char KeyBuf[256] = {};
        snprintf(KeyBuf, sizeof(KeyBuf), "%s:0x%llx:%u:%d", K.StructName.c_str(), (unsigned long long)K.Offset, K.Size, K.IsWrite ? 1 : 0);
        SortedKstruct.push_back({ KeyBuf, &R });
    }
    std::sort(SortedKstruct.begin(), SortedKstruct.end(), [](const auto& A, const auto& B) { return A.first < B.first; });
    for (size_t Idx = 0; Idx < SortedKstruct.size(); ++Idx) {
        const KstructAccessRecord& R = *SortedKstruct[Idx].second;
        Out << "    {\"struct\": \"" << detail::JsonEscape(R.StructName) << "\", \"offset\": \"" << HexStr(R.Offset)
            << "\", \"offset_int\": " << R.Offset << ", \"size\": " << R.Size
            << ", \"op\": \"" << (R.IsWrite ? "write" : "read") << "\", \"count\": " << R.Count
            << ", \"last_value\": \"" << HexStr(R.LastValue) << "\", \"first_caller_rva\": \"" << HexStr(R.FirstCallerRva) << "\"}";
        if (Idx + 1 < SortedKstruct.size()) Out << ",";
        Out << "\n";
    }
    Out << "  ]\n}\n";
    Out.flush();
    return true;
}

bool WriteSysinfoDumpJson(
    const std::string& Path,
    const std::vector<SysinfoModuleRecord>& MappedMods,
    size_t LdrModuleCount)
{
    auto& S = Get();
    std::lock_guard<std::mutex> G(S.Lock);
    std::ofstream Out(Path, std::ios::binary | std::ios::trunc);
    if (!Out.is_open()) return false;
    uint32_t CiOptions = 0x00000001u | ((S.Profile.Loaded && S.Profile.HypervisorPresent) ? 0x00000400u : 0u);

    Out << "{\n  \"profile_name\": \"" << detail::JsonEscape(S.Profile.Name.empty() ? "host_default" : S.Profile.Name) << "\",\n";
    Out << "  \"profile_loaded\": " << (S.Profile.Loaded ? "true" : "false") << ",\n";
    Out << "  \"system_module_information\": {\n    \"info_class\": 11,\n";
    Out << "    \"mapped_module_count\": " << MappedMods.size() << ",\n    \"ldr_entry_count\": " << LdrModuleCount << ",\n    \"modules\": [\n";
    for (size_t I = 0; I < MappedMods.size(); I++) {
        const auto& M = MappedMods[I];
        Out << "      {\"name\": \"" << detail::JsonEscape(M.Name) << "\", \"uc_base\": \"" << HexStr(M.UcBase) << "\", \"size\": " << M.Size << "}";
        if (I + 1 < MappedMods.size()) Out << ",";
        Out << "\n";
    }
    Out << "    ]\n  },\n";
    Out << "  \"system_code_integrity_information\": {\n    \"info_class\": 103,\n    \"code_integrity_options\": \""
        << HexStr(CiOptions) << "\",\n    \"dse_enabled\": true,\n    \"hvci_hint\": " << ((CiOptions & 0x400) ? "true" : "false") << "\n  },\n";
    Out << "  \"system_firmware_table_information\": {\n    \"info_class\": 76,\n    \"provider_signature\": \"RSMB\",\n";
    Out << "    \"cpu_vendor\": \"" << detail::JsonEscape(S.Profile.CpuVendor) << "\",\n";
    Out << "    \"cpu_brand\": \"" << detail::JsonEscape(S.Profile.CpuBrand) << "\",\n";
    Out << "    \"hypervisor_present\": " << (S.Profile.HypervisorPresent ? "true" : "false") << ",\n";
    Out << "    \"hypervisor_vendor\": \"" << detail::JsonEscape(S.Profile.HypervisorVendor) << "\",\n";
    Out << "    \"smbios_manufacturer\": \"" << detail::JsonEscape(S.Profile.SmbiosManufacturer) << "\",\n";
    Out << "    \"smbios_product\": \"" << detail::JsonEscape(S.Profile.SmbiosProduct) << "\"\n  }\n}\n";
    Out.flush();
    return true;
}

} // namespace KevlarTelemetry
