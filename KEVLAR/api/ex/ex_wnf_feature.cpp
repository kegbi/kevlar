#include "include/common.h"
#include "api/ex/ex_wnf_feature.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr uint32_t kMaxFeatureUpdates = 1024u;
constexpr uint32_t kMaxWnfPayloadBytes = 4096u;
constexpr uint32_t kMaxFeatureUsageCounts = 4096u;
constexpr uint32_t kWnfEventDataChanged = 1u;

constexpr NTSTATUS kStatusRevisionMismatch = (NTSTATUS)0xC0000059L;
constexpr NTSTATUS kStatusInvalidInfoClass = (NTSTATUS)0xC0000003L;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;
constexpr NTSTATUS kStatusInvalidHandle = (NTSTATUS)0xC0000008L;

// WDK x64 RTL_FEATURE_CONFIGURATION (0x0C bytes)
struct GuestFeatureConfig { uint32_t FeatureId; uint32_t BitFields; uint32_t VariantPayload; };
static_assert(sizeof(GuestFeatureConfig) == 0x0C, "RTL_FEATURE_CONFIGURATION must be 0x0C bytes");

// WDK x64 RTL_FEATURE_CONFIGURATION_UPDATE (0x20 bytes)
struct GuestFeatureUpdate {
    uint32_t FeatureId; uint32_t Priority; uint32_t EnabledState; uint32_t EnabledStateOptions;
    uint32_t Variant; uint32_t VariantPayloadKind; uint32_t VariantPayload; uint32_t Operation;
};
static_assert(sizeof(GuestFeatureUpdate) == 0x20, "RTL_FEATURE_CONFIGURATION_UPDATE must be 0x20 bytes");

struct GuestFeatureUsageReport { uint32_t FeatureId; uint16_t Version; uint16_t Variant; };
static_assert(sizeof(GuestFeatureUsageReport) == 0x08, "RTL_FEATURE_USAGE_REPORT must be 0x08 bytes");

struct FeatureNotifyEntry { uint64_t CallbackUc = 0; uint64_t ContextUc = 0; };
struct WnfStateEntry { bool Exists = false; uint32_t ChangeStamp = 0; uint32_t MaxSize = kMaxWnfPayloadBytes; std::vector<uint8_t> Data; };
struct WnfSubEntry {
    uint64_t SubHandle = 0; uint64_t StateName = 0; uint64_t StateNameVa = 0;
    uint32_t EventMask = 0; uint64_t CallbackUc = 0; uint64_t ContextUc = 0; bool IsEx = false;
};

// Leaf mutexes: never invoke guest callbacks, allocate/free pool, or acquire PoolLock/EngineLock while held.
std::mutex gFeatureMu;
uint64_t gFeatureChangeStamp = 1ULL;
std::unordered_map<uint32_t, GuestFeatureConfig> gFeatureConfigs;
std::unordered_map<uint64_t, FeatureNotifyEntry> gFeatureNotifies;
std::unordered_map<uint64_t, uint64_t> gFeatureUsageProviders;
std::unordered_map<uint32_t, uint64_t> gFeatureUsageCounts;
uint64_t gFeatureFlushArmCount = 0ULL;
uint64_t gNextFeatureNotifyHandle = 0xFEA00001ULL;
uint64_t gNextFeatureUsageHandle = 0xFEB00001ULL;

std::mutex gWnfMu;
std::unordered_map<uint64_t, WnfStateEntry> gWnfStates;
std::unordered_map<uint64_t, WnfSubEntry> gWnfSubs;
uint64_t gNextWnfSubHandle = 0x574E460000000001ULL;
uint64_t gNextWnfStateSeq = 1ULL;

thread_local bool gInFeatureCallback = false;
thread_local bool gInWnfCallback = false;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedPoolAllocationBase(uint64_t UcAddr) {
    if (!UcAddr) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(UcAddr);
    return (It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr);
}

bool CheckedRange(uint64_t Base, uint64_t Count, uint64_t ElemSize, uint64_t& OutTotal) {
    if (ElemSize != 0 && Count > (UINT64_MAX - Base) / ElemSize) return false;
    uint64_t Bytes = Count * ElemSize;
    if (Base + Bytes < Base) return false;
    OutTotal = Bytes;
    return true;
}

void InvokeFeatureCallbacks(const std::vector<FeatureNotifyEntry>& Callbacks) {
    if (Callbacks.empty() || gInFeatureCallback) return;
    gInFeatureCallback = true;
    for (const auto& Entry : Callbacks) {
        if (Entry.CallbackUc) UnicornEmu::InvokeGuestFunction(Entry.CallbackUc, Entry.ContextUc, 0, 0, 0, 1, nullptr, 0);
    }
    gInFeatureCallback = false;
}

void InvokeWnfCallbacks(const std::vector<WnfSubEntry>& Callbacks, uint32_t NewStamp) {
    if (Callbacks.empty() || gInWnfCallback) return;
    gInWnfCallback = true;
    for (const auto& Sub : Callbacks) {
        if (Sub.CallbackUc) {
            UnicornEmu::InvokeGuestFunction(
                Sub.CallbackUc, Sub.SubHandle, Sub.StateNameVa, kWnfEventDataChanged, NewStamp,
                6, nullptr, 0, 0xFFFFFFFFu, 0x40000ULL, 0, Sub.ContextUc);
        }
    }
    gInWnfCallback = false;
}

// ---------- Rtl*Feature* (9 exports) ----------

NTSTATUS h_RtlQueryFeatureConfiguration(uint32_t FeatureId, uint32_t ConfigurationType, uint64_t* ChangeStamp, void* FeatureConfiguration) {
    (void)ConfigurationType;
    if (!ChangeStamp || !FeatureConfiguration) return STATUS_INVALID_PARAMETER;
    uint64_t Stamp = 0; GuestFeatureConfig Cfg{}; bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        Stamp = gFeatureChangeStamp;
        auto It = gFeatureConfigs.find(FeatureId);
        if (It != gFeatureConfigs.end()) { Cfg = It->second; Found = true; }
    }
    uc_engine* Uc = CurrentUc();
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ChangeStamp, &Stamp, sizeof(Stamp))) return STATUS_INVALID_PARAMETER;
    if (!Found) return STATUS_NOT_FOUND;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)FeatureConfiguration, &Cfg, sizeof(Cfg)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

uint64_t h_RtlQueryFeatureConfigurationChangeStamp() {
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    return gFeatureChangeStamp;
}

NTSTATUS h_RtlRegisterFeatureConfigurationChangeNotification(
    PVOID Callback, PVOID Context, const uint64_t* ObservedChangeStamp, uint64_t* RegistrationHandle)
{
    if (!Callback || !RegistrationHandle) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    bool HasObserved = (ObservedChangeStamp != nullptr);
    uint64_t Observed = 0;
    if (HasObserved && !UnicornMem::ReadGuestBytes(Uc, (uint64_t)ObservedChangeStamp, &Observed, sizeof(Observed)))
        return STATUS_INVALID_PARAMETER;
    uint64_t Handle = 0; bool ShouldFire = false;
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        Handle = gNextFeatureNotifyHandle++;
        gFeatureNotifies[Handle] = FeatureNotifyEntry{ (uint64_t)Callback, (uint64_t)Context };
        ShouldFire = (HasObserved && Observed != gFeatureChangeStamp);
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)RegistrationHandle, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        gFeatureNotifies.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }
    if (ShouldFire) InvokeFeatureCallbacks({ FeatureNotifyEntry{ (uint64_t)Callback, (uint64_t)Context } });
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlUnregisterFeatureConfigurationChangeNotification(uint64_t RegistrationHandle) {
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    return (gFeatureNotifies.erase(RegistrationHandle) > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS h_RtlRegisterFeatureUsageProvider(PVOID ProviderInfo, uint64_t* Handle) {
    if (!Handle) return STATUS_INVALID_PARAMETER;
    uint64_t NewHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        NewHandle = gNextFeatureUsageHandle++;
        gFeatureUsageProviders[NewHandle] = (uint64_t)ProviderInfo;
    }
    if (!UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)Handle, &NewHandle, sizeof(NewHandle))) {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        gFeatureUsageProviders.erase(NewHandle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlUnregisterFeatureUsageProvider(uint64_t Handle) {
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    return (gFeatureUsageProviders.erase(Handle) > 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

NTSTATUS h_RtlNotifyFeatureUsage(const void* UsageReport) {
    if (!UsageReport) return STATUS_INVALID_PARAMETER;
    GuestFeatureUsageReport Report{};
    if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)UsageReport, &Report, sizeof(Report)))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    if (gFeatureUsageCounts.find(Report.FeatureId) != gFeatureUsageCounts.end() ||
        gFeatureUsageCounts.size() < kMaxFeatureUsageCounts) {
        gFeatureUsageCounts[Report.FeatureId]++;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlRecordFeatureUsage(uint32_t FeatureId, uint32_t ReportingKind, uint32_t ReportingOptions, const char* OriginName) {
    (void)ReportingKind; (void)ReportingOptions; (void)OriginName;
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    if (gFeatureUsageCounts.find(FeatureId) != gFeatureUsageCounts.end() ||
        gFeatureUsageCounts.size() < kMaxFeatureUsageCounts) {
        gFeatureUsageCounts[FeatureId]++;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlArmFeatureUsageProviderFlushNotification(uint64_t Handle) {
    std::lock_guard<std::mutex> Guard(gFeatureMu);
    if (Handle != 0 && gFeatureUsageProviders.find(Handle) == gFeatureUsageProviders.end())
        return STATUS_NOT_FOUND;
    gFeatureFlushArmCount++;
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlQueryAllFeatureConfigurations(
    uint32_t ConfigurationType, uint64_t* ChangeStamp, void* FeatureConfigurations, uint32_t* ConfigurationCount)
{
    (void)ConfigurationType;
    if (!ConfigurationCount) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint32_t CallerCount = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ConfigurationCount, &CallerCount, sizeof(CallerCount)))
        return STATUS_INVALID_PARAMETER;
    uint64_t Stamp = 0; std::vector<GuestFeatureConfig> Snapshot;
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        Stamp = gFeatureChangeStamp;
        Snapshot.reserve(gFeatureConfigs.size());
        for (const auto& [Id, Cfg] : gFeatureConfigs) { (void)Id; Snapshot.push_back(Cfg); }
    }
    std::sort(Snapshot.begin(), Snapshot.end(), [](const GuestFeatureConfig& A, const GuestFeatureConfig& B) { return A.FeatureId < B.FeatureId; });
    if (ChangeStamp && !UnicornMem::WriteGuestBytes(Uc, (uint64_t)ChangeStamp, &Stamp, sizeof(Stamp))) return STATUS_INVALID_PARAMETER;
    uint32_t Needed = (uint32_t)Snapshot.size();
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ConfigurationCount, &Needed, sizeof(Needed))) return STATUS_INVALID_PARAMETER;
    if (CallerCount < Needed) return STATUS_BUFFER_TOO_SMALL;
    if (Needed > 0) {
        uint64_t TotalBytes = 0;
        if (!FeatureConfigurations || !CheckedRange((uint64_t)FeatureConfigurations, Needed, sizeof(GuestFeatureConfig), TotalBytes))
            return STATUS_INVALID_PARAMETER;
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FeatureConfigurations, Snapshot.data(), (size_t)TotalBytes))
            return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlSetFeatureConfigurations(
    const uint64_t* PreviousChangeStamp, uint32_t ConfigurationType, const void* Updates, uint32_t UpdateCount)
{
    (void)ConfigurationType;
    if (UpdateCount > kMaxFeatureUpdates || (UpdateCount > 0 && !Updates)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    bool HasExpected = (PreviousChangeStamp != nullptr);
    uint64_t ExpectedStamp = 0;
    if (HasExpected && !UnicornMem::ReadGuestBytes(Uc, (uint64_t)PreviousChangeStamp, &ExpectedStamp, sizeof(ExpectedStamp)))
        return STATUS_INVALID_PARAMETER;
    std::vector<GuestFeatureUpdate> ParsedUpdates;
    if (UpdateCount > 0) {
        uint64_t TotalBytes = 0;
        if (!CheckedRange((uint64_t)Updates, UpdateCount, sizeof(GuestFeatureUpdate), TotalBytes)) return STATUS_INVALID_PARAMETER;
        ParsedUpdates.resize(UpdateCount);
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Updates, ParsedUpdates.data(), (size_t)TotalBytes)) return STATUS_INVALID_PARAMETER;
    }
    std::vector<FeatureNotifyEntry> Callbacks;
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        if (HasExpected && ExpectedStamp != gFeatureChangeStamp) return kStatusRevisionMismatch;
        for (const auto& Upd : ParsedUpdates) {
            if (Upd.Operation == 0xFFFFFFFFu) { gFeatureConfigs.erase(Upd.FeatureId); continue; }
            GuestFeatureConfig Cfg{};
            Cfg.FeatureId = Upd.FeatureId;
            Cfg.BitFields = (Upd.Priority & 0xFu) | ((Upd.EnabledState & 0x3u) << 4) |
                            ((Upd.Variant & 0x3Fu) << 8) | ((Upd.VariantPayloadKind & 0x3u) << 14);
            Cfg.VariantPayload = Upd.VariantPayload;
            gFeatureConfigs[Upd.FeatureId] = Cfg;
        }
        gFeatureChangeStamp++;
        Callbacks.reserve(gFeatureNotifies.size());
        for (const auto& [H, Entry] : gFeatureNotifies) { (void)H; Callbacks.push_back(Entry); }
    }
    InvokeFeatureCallbacks(Callbacks);
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlQueryFeatureUsageNotificationSubscriptions(void* Subscriptions, uint32_t* SubscriptionCount) {
    (void)Subscriptions;
    if (!SubscriptionCount) return STATUS_INVALID_PARAMETER;
    uint32_t Zero = 0;
    return UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)SubscriptionCount, &Zero, sizeof(Zero)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- WNF helpers & handlers (11 handlers / 18 export names) ----------

NTSTATUS QueryWnfStateDataByName(uint64_t StateNameVal, uint32_t* ChangeStamp, void* OutputBuffer, uint32_t* OutputBufferSize) {
    if (!ChangeStamp || !OutputBufferSize) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint32_t CallerAvail = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)OutputBufferSize, &CallerAvail, sizeof(CallerAvail))) return STATUS_INVALID_PARAMETER;
    uint32_t Stamp = 0; std::vector<uint8_t> Data;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        auto It = gWnfStates.find(StateNameVal);
        if (It != gWnfStates.end()) { Stamp = It->second.ChangeStamp; Data = It->second.Data; }
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)ChangeStamp, &Stamp, sizeof(Stamp))) return STATUS_INVALID_PARAMETER;
    uint32_t Needed = (uint32_t)Data.size();
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutputBufferSize, &Needed, sizeof(Needed))) return STATUS_INVALID_PARAMETER;
    if (CallerAvail < Needed) return STATUS_BUFFER_TOO_SMALL;
    if (Needed > 0) {
        uint64_t TotalBytes = 0;
        if (!OutputBuffer || !CheckedRange((uint64_t)OutputBuffer, Needed, 1u, TotalBytes)) return STATUS_INVALID_PARAMETER;
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutputBuffer, Data.data(), (size_t)TotalBytes)) return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS UpdateWnfStateDataCommon(
    const uint64_t* StateName, const void* Buffer, uint32_t Length,
    const GUID* TypeId, const void* ExplicitScope, uint32_t MatchingChangeStamp, uint32_t CheckStamp)
{
    (void)TypeId; (void)ExplicitScope;
    if (!StateName || Length > kMaxWnfPayloadBytes || (Length > 0 && !Buffer)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Payload;
    if (Length > 0) {
        uint64_t TotalBytes = 0;
        if (!CheckedRange((uint64_t)Buffer, Length, 1u, TotalBytes)) return STATUS_INVALID_PARAMETER;
        Payload.resize(Length);
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buffer, Payload.data(), (size_t)TotalBytes)) return STATUS_INVALID_PARAMETER;
    }
    uint32_t NewStamp = 0; std::vector<WnfSubEntry> MatchingSubs;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        auto& Entry = gWnfStates[StateNameVal];
        if (CheckStamp != 0 && Entry.ChangeStamp != MatchingChangeStamp) return STATUS_UNSUCCESSFUL;
        Entry.Exists = true; Entry.Data = std::move(Payload); Entry.ChangeStamp++;
        NewStamp = Entry.ChangeStamp;
        for (const auto& [H, Sub] : gWnfSubs) {
            (void)H;
            if (Sub.IsEx && Sub.StateName == StateNameVal && Sub.CallbackUc != 0) MatchingSubs.push_back(Sub);
        }
    }
    InvokeWnfCallbacks(MatchingSubs, NewStamp);
    return STATUS_SUCCESS;
}

NTSTATUS h_ExSubscribeWnfStateChange(
    uint64_t* Subscription, const uint64_t* StateName, uint32_t EventMask,
    uint32_t ExplicitChangeStamp, PVOID Callback, PVOID CallbackContext)
{
    (void)ExplicitChangeStamp;
    if (!Subscription || !StateName) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    uint64_t NameSlotUc = UnicornMem::AllocatePoolWithTag(Uc, 16, 'fnWK');
    if (!NameSlotUc) return (NTSTATUS)0xC000009AL;
    if (!UnicornMem::WriteGuestBytes(Uc, NameSlotUc, &StateNameVal, sizeof(StateNameVal))) {
        UnicornMem::FreePool(Uc, NameSlotUc);
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t SubHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        SubHandle = gNextWnfSubHandle++;
        gWnfSubs[SubHandle] = WnfSubEntry{ SubHandle, StateNameVal, NameSlotUc, EventMask, (uint64_t)Callback, (uint64_t)CallbackContext, true };
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)Subscription, &SubHandle, sizeof(SubHandle))) {
        { std::lock_guard<std::mutex> Guard(gWnfMu); gWnfSubs.erase(SubHandle); }
        if (IsOwnedPoolAllocationBase(NameSlotUc)) UnicornMem::FreePool(Uc, NameSlotUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ExUnsubscribeWnfStateChange(uint64_t Subscription) {
    uint64_t NameSlotUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        auto It = gWnfSubs.find(Subscription);
        if (It == gWnfSubs.end()) return kStatusInvalidHandle;
        NameSlotUc = It->second.StateNameVa;
        gWnfSubs.erase(It);
    }
    if (IsOwnedPoolAllocationBase(NameSlotUc)) UnicornMem::FreePool(CurrentUc(), NameSlotUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_ExQueryWnfStateData(uint64_t Subscription, uint32_t* ChangeStamp, void* OutputBuffer, uint32_t* OutputBufferSize) {
    uint64_t StateNameVal = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        auto It = gWnfSubs.find(Subscription);
        if (It == gWnfSubs.end()) return kStatusInvalidHandle;
        StateNameVal = It->second.StateName;
    }
    return QueryWnfStateDataByName(StateNameVal, ChangeStamp, OutputBuffer, OutputBufferSize);
}

NTSTATUS h_ExUpdateWnfStateData(
    const uint64_t* StateName, const void* Buffer, uint32_t Length,
    const GUID* TypeId, const void* ExplicitScope, uint32_t MatchingChangeStamp, uint32_t CheckStamp)
{
    return UpdateWnfStateDataCommon(StateName, Buffer, Length, TypeId, ExplicitScope, MatchingChangeStamp, CheckStamp);
}

NTSTATUS h_ZwQueryWnfStateData(
    const uint64_t* StateName, const GUID* TypeId, const void* ExplicitScope,
    uint32_t* ChangeStamp, void* Buffer, uint32_t* BufferSize)
{
    (void)TypeId; (void)ExplicitScope;
    if (!StateName) return STATUS_INVALID_PARAMETER;
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    return QueryWnfStateDataByName(StateNameVal, ChangeStamp, Buffer, BufferSize);
}

NTSTATUS h_ZwSubscribeWnfStateChange(const uint64_t* StateName, uint32_t ChangeStamp, uint32_t EventMask, uint64_t* SubscriptionId) {
    (void)ChangeStamp;
    if (!StateName || !SubscriptionId) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    uint64_t SubId = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        SubId = gNextWnfSubHandle++;
        gWnfSubs[SubId] = WnfSubEntry{ SubId, StateNameVal, 0, EventMask, 0, 0, false };
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)SubscriptionId, &SubId, sizeof(SubId))) {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        gWnfSubs.erase(SubId);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwUnsubscribeWnfStateChange(const uint64_t* StateName) {
    if (!StateName) return STATUS_INVALID_PARAMETER;
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gWnfMu);
    for (auto It = gWnfSubs.begin(); It != gWnfSubs.end();) {
        It = (!It->second.IsEx && It->second.StateName == StateNameVal) ? gWnfSubs.erase(It) : std::next(It);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwQueryWnfStateNameInformation(
    const uint64_t* StateName, uint32_t NameInfoClass, const void* ExplicitScope, void* InfoBuffer, uint32_t InfoBufferSize)
{
    (void)ExplicitScope;
    if (!StateName || !InfoBuffer) return STATUS_INVALID_PARAMETER;
    if (NameInfoClass < 1u || NameInfoClass > 3u) return kStatusInvalidInfoClass;
    if (InfoBufferSize < sizeof(uint32_t)) return STATUS_BUFFER_TOO_SMALL;
    uc_engine* Uc = CurrentUc();
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    uint32_t Result = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        if (NameInfoClass == 1u) {
            auto It = gWnfStates.find(StateNameVal);
            Result = (It != gWnfStates.end() && It->second.Exists) ? 1u : 0u;
        } else if (NameInfoClass == 2u) {
            for (const auto& [H, Sub] : gWnfSubs) { (void)H; if (Sub.StateName == StateNameVal) { Result = 1u; break; } }
        } else if (NameInfoClass == 3u) {
            Result = 1u;
        }
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuffer, &Result, sizeof(Result)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_ZwCreateWnfStateName(
    uint64_t* StateName, uint32_t NameLifetime, uint32_t DataScope, BOOLEAN PersistData,
    const GUID* TypeId, uint32_t MaximumStateSize, void* SecurityDescriptor)
{
    (void)NameLifetime; (void)DataScope; (void)PersistData; (void)TypeId; (void)SecurityDescriptor;
    if (!StateName) return STATUS_INVALID_PARAMETER;
    uint32_t ClampedMax = (MaximumStateSize == 0 || MaximumStateSize > kMaxWnfPayloadBytes) ? kMaxWnfPayloadBytes : MaximumStateSize;
    uint64_t NewName = 0;
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        uint64_t Seq = gNextWnfStateSeq++;
        NewName = (0xA3BC007400000000ULL | (Seq & 0x00000000FFFFFFFFULL)) ^ 0x41C64E6DA3BC0074ULL;
        gWnfStates[NewName] = WnfStateEntry{ true, 0, ClampedMax, {} };
    }
    if (!UnicornMem::WriteGuestBytes(CurrentUc(), (uint64_t)StateName, &NewName, sizeof(NewName))) {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        gWnfStates.erase(NewName);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwDeleteWnfStateName(const uint64_t* StateName) {
    if (!StateName) return STATUS_INVALID_PARAMETER;
    uint64_t StateNameVal = 0;
    if (!UnicornMem::ReadGuestBytes(CurrentUc(), (uint64_t)StateName, &StateNameVal, sizeof(StateNameVal))) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gWnfMu);
    return (gWnfStates.erase(StateNameVal) > 0) ? STATUS_SUCCESS : kStatusObjectNameNotFound;
}

} // namespace

namespace ExWnfFeature {

void RegisterExWnfFeatureExports() {
    Provider::AddFuncImpl("RtlQueryFeatureConfiguration", h_RtlQueryFeatureConfiguration);
    Provider::AddFuncImpl("RtlQueryFeatureConfigurationChangeStamp", h_RtlQueryFeatureConfigurationChangeStamp);
    Provider::AddFuncImpl("RtlRegisterFeatureConfigurationChangeNotification", h_RtlRegisterFeatureConfigurationChangeNotification);
    Provider::AddFuncImpl("RtlUnregisterFeatureConfigurationChangeNotification", h_RtlUnregisterFeatureConfigurationChangeNotification);
    Provider::AddFuncImpl("RtlRegisterFeatureUsageProvider", h_RtlRegisterFeatureUsageProvider);
    Provider::AddFuncImpl("RtlUnregisterFeatureUsageProvider", h_RtlUnregisterFeatureUsageProvider);
    Provider::AddFuncImpl("RtlNotifyFeatureUsage", h_RtlNotifyFeatureUsage);
    Provider::AddFuncImpl("RtlRecordFeatureUsage", h_RtlRecordFeatureUsage);
    Provider::AddFuncImpl("RtlArmFeatureUsageProviderFlushNotification", h_RtlArmFeatureUsageProviderFlushNotification);
    Provider::AddFuncImpl("RtlQueryAllFeatureConfigurations", h_RtlQueryAllFeatureConfigurations);
    Provider::AddFuncImpl("RtlSetFeatureConfigurations", h_RtlSetFeatureConfigurations);
    Provider::AddFuncImpl("RtlQueryFeatureUsageNotificationSubscriptions", h_RtlQueryFeatureUsageNotificationSubscriptions);

    Provider::AddFuncImpl("ExSubscribeWnfStateChange", h_ExSubscribeWnfStateChange);
    Provider::AddFuncImpl("ExUnsubscribeWnfStateChange", h_ExUnsubscribeWnfStateChange);
    Provider::AddFuncImpl("ExQueryWnfStateData", h_ExQueryWnfStateData);
    Provider::AddFuncImpl("ExUpdateWnfStateData", h_ExUpdateWnfStateData);

    Provider::AddFuncImpl("ZwUpdateWnfStateData", h_ExUpdateWnfStateData);
    Provider::AddFuncImpl("NtUpdateWnfStateData", h_ExUpdateWnfStateData);
    Provider::AddFuncImpl("ZwQueryWnfStateData", h_ZwQueryWnfStateData);
    Provider::AddFuncImpl("NtQueryWnfStateData", h_ZwQueryWnfStateData);
    Provider::AddFuncImpl("ZwSubscribeWnfStateChange", h_ZwSubscribeWnfStateChange);
    Provider::AddFuncImpl("NtSubscribeWnfStateChange", h_ZwSubscribeWnfStateChange);
    Provider::AddFuncImpl("ZwUnsubscribeWnfStateChange", h_ZwUnsubscribeWnfStateChange);
    Provider::AddFuncImpl("NtUnsubscribeWnfStateChange", h_ZwUnsubscribeWnfStateChange);
    Provider::AddFuncImpl("ZwQueryWnfStateNameInformation", h_ZwQueryWnfStateNameInformation);
    Provider::AddFuncImpl("NtQueryWnfStateNameInformation", h_ZwQueryWnfStateNameInformation);
    Provider::AddFuncImpl("ZwCreateWnfStateName", h_ZwCreateWnfStateName);
    Provider::AddFuncImpl("NtCreateWnfStateName", h_ZwCreateWnfStateName);
    Provider::AddFuncImpl("ZwDeleteWnfStateName", h_ZwDeleteWnfStateName);
    Provider::AddFuncImpl("NtDeleteWnfStateName", h_ZwDeleteWnfStateName);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gFeatureMu);
        gFeatureChangeStamp = 1ULL; gFeatureConfigs.clear(); gFeatureNotifies.clear();
        gFeatureUsageProviders.clear(); gFeatureUsageCounts.clear(); gFeatureFlushArmCount = 0ULL;
        gNextFeatureNotifyHandle = 0xFEA00001ULL; gNextFeatureUsageHandle = 0xFEB00001ULL;
    }
    {
        std::lock_guard<std::mutex> Guard(gWnfMu);
        gWnfStates.clear(); gWnfSubs.clear();
        gNextWnfSubHandle = 0x574E460000000001ULL; gNextWnfStateSeq = 1ULL;
    }
    gInFeatureCallback = false; gInWnfCallback = false;
}

} // namespace ExWnfFeature
