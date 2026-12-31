#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "api/ke/ke_misc.h"
#include "api/ke/ke_timer.h"
#include "api/ob/cm_callback.h"
#include "api/ps/ci_policy.h"
#include "core/debug/dbg_bugcheck.h"
#include "core/exec/timing_spoof.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "include/unaligned_io.h"
#include <Logger/Logger.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace KevlarSnapshot::detail {
namespace {

std::vector<uint8_t> ParseSysHexBytes(const std::string& Hex) {
    std::vector<uint8_t> Out;
    for (size_t I = 0; I + 1 < Hex.size();) {
        if (Hex[I] == ' ' || Hex[I] == '\t') { I++; continue; }
        char ByteStr[3] = { Hex[I], Hex[I + 1], 0 };
        Out.push_back((uint8_t)strtoul(ByteStr, nullptr, 16));
        I += 2;
    }
    return Out;
}

std::wstring ToWideAsciiSys(const std::string& S) {
    std::wstring W;
    W.reserve(S.size());
    for (char C : S) W.push_back((wchar_t)(unsigned char)C);
    return W;
}

} // namespace

bool TryHandleSysReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq) {
    if (Op != "fire_cm_callback" && Op != "fire_nmi" && Op != "fire_bound_callback" &&
        Op != "fire_se_image_verify" && Op != "fire_bugcheck_reason" &&
        Op != "tick_timers" && Op != "flush_dpcs" && Op != "set_ci_policy" &&
        Op != "set_kusd" && Op != "run_worker" && Op != "tick_workers") {
        return false;
    }

    LARGE_INTEGER T0, T1;
    QueryPerformanceCounter(&T0);
    KevlarTelemetry::IoctlReplayRecord Rec;
    Rec.Op = Op;

    if (Op == "fire_cm_callback") {
        if (!CmCallbackManager::HasRegisteredCallbacks()) {
            Rec.Status = (uint32_t)STATUS_NOT_IMPLEMENTED;
            Rec.HasOutputU32 = true;
            Rec.OutputU32 = Rec.Status;
        } else {
            std::string Action = OpObj.GetString("action");
            if (Action.empty()) Action = "open_key";
            std::string PathStr = OpObj.GetString("path");
            if (PathStr.empty()) PathStr = "\\Registry\\Machine\\Software\\Test";
            std::string ValNameStr = OpObj.GetString("value_name");
            if (ValNameStr.empty()) ValNameStr = "TestValue";
            std::wstring WPath = ToWideAsciiSys(PathStr);
            std::wstring WValName = ToWideAsciiSys(ValNameStr);
            ACCESS_MASK DesiredAccess = (ACCESS_MASK)OpObj.GetU64Or("desired_access", 0x20019ULL);
            ULONG ValueType = (ULONG)OpObj.GetU64Or("value_type", 4ULL);
            auto InBytes = ParseSysHexBytes(OpObj.GetString("in_hex"));
            if (Action == "set_value" && InBytes.empty()) {
                InBytes.assign(4u, 0u);
            }

            const HANDLE SynthKeyHandle = (HANDLE)0x000000007C000001ULL;
            CmCallbackManager::CmPreResult Pre;
            NTSTATUS FinalStatus = STATUS_SUCCESS;

            if (Action == "create_key" || Action == "open_key") {
                bool IsCreate = (Action == "create_key");
                Pre = CmCallbackManager::NotifyPreCreateOrOpenKeyEx(IsCreate, WPath.c_str(), DesiredAccess);
                FinalStatus = Pre.ShouldAbort()
                    ? Pre.Status
                    : CmCallbackManager::NotifyPostCreateOrOpenKeyEx(Pre, SynthKeyHandle, WPath, STATUS_SUCCESS);
            } else if (Action == "set_value") {
                Pre = CmCallbackManager::NotifyPreSetValueKey(
                    SynthKeyHandle, WPath, WValName, 0, ValueType,
                    InBytes.empty() ? nullptr : InBytes.data(), (ULONG)InBytes.size());
                FinalStatus = Pre.ShouldAbort()
                    ? Pre.Status
                    : CmCallbackManager::NotifyPostSetValueKey(Pre, STATUS_SUCCESS);
            } else if (Action == "query_value") {
                uint64_t InfoUc = UnicornMem::AllocatePoolWithTag(Uc, 0x100u, 'qCmR');
                uint64_t ResLenUc = UnicornMem::AllocatePoolWithTag(Uc, 4u, 'lCmR');
                if (InfoUc) {
                    if (auto* P = UnicornMem::UcToHost(InfoUc)) memset(P, 0, 0x100u);
                }
                if (ResLenUc) {
                    if (auto* P = (uint32_t*)UnicornMem::UcToHost(ResLenUc)) *P = 0;
                }
                Pre = CmCallbackManager::NotifyPreQueryValueKey(
                    SynthKeyHandle, WPath, WValName, 2u /*KeyValuePartialInformation*/, InfoUc, 0x100u, ResLenUc);
                FinalStatus = Pre.ShouldAbort()
                    ? Pre.Status
                    : CmCallbackManager::NotifyPostQueryValueKey(Pre, STATUS_SUCCESS);
                if (InfoUc && UnicornMem::IsTracked(InfoUc)) UnicornMem::FreePool(Uc, InfoUc);
                if (ResLenUc && UnicornMem::IsTracked(ResLenUc)) UnicornMem::FreePool(Uc, ResLenUc);
            } else if (Action == "delete_value") {
                Pre = CmCallbackManager::NotifyPreDeleteValueKey(SynthKeyHandle, WPath, WValName);
                FinalStatus = Pre.ShouldAbort()
                    ? Pre.Status
                    : CmCallbackManager::NotifyPostDeleteValueKey(Pre, STATUS_SUCCESS);
            } else if (Action == "delete_key") {
                Pre = CmCallbackManager::NotifyPreDeleteKey(SynthKeyHandle, WPath);
                FinalStatus = Pre.ShouldAbort()
                    ? Pre.Status
                    : CmCallbackManager::NotifyPostDeleteKey(Pre, STATUS_SUCCESS);
            } else {
                FinalStatus = STATUS_INVALID_PARAMETER;
            }

            Rec.Status = (uint32_t)FinalStatus;
            Rec.Information = (Pre.Kind == CmCallbackManager::CmPreKind::Bypass)
                ? 2ULL
                : (Pre.Kind == CmCallbackManager::CmPreKind::Error ? 1ULL : 0ULL);
            Rec.HasOutputU32 = true;
            Rec.OutputU32 = (uint32_t)FinalStatus;
            Logger::Log("{GRN}[REPLAY] fire_cm_callback: action=%s path=%s val=%s -> status=0x%08x kind=%llu{RESET}\n",
                Action.c_str(), PathStr.c_str(), ValNameStr.c_str(),
                (unsigned)Rec.Status, (unsigned long long)Rec.Information);
        }
    } else if (Op == "fire_nmi") {
        bool DummyFound = false;
        bool InitialHandled = OpObj.GetBoolOrInt("handled", false, DummyFound);
        uint32_t InvokedCount = 0;
        bool FinalHandled = KeDispatchNmiCallbacks(InitialHandled, &InvokedCount);
        Rec.Status = (InvokedCount > 0) ? 0u : (uint32_t)STATUS_NOT_IMPLEMENTED;
        Rec.Information = ((uint64_t)InvokedCount << 32) | (FinalHandled ? 1ULL : 0ULL);
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = FinalHandled ? 1u : 0u;
        Logger::Log("{GRN}[REPLAY] fire_nmi: invoked=%u handled=%d -> status=0x%08x{RESET}\n",
            InvokedCount, FinalHandled ? 1 : 0, (unsigned)Rec.Status);
    } else if (Op == "fire_bound_callback") {
        uint32_t Res = KeDispatchBoundCallbacks();
        Rec.Status = 0u;
        Rec.Information = (uint64_t)Res;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = Res;
        Logger::Log("{GRN}[REPLAY] fire_bound_callback -> result=%u{RESET}\n", Res);
    } else if (Op == "fire_se_image_verify") {
        const uint32_t ImgType = (uint32_t)OpObj.GetU64Or("image_type", 0ULL);
        const uint32_t VerifyLevel = (uint32_t)OpObj.GetU64Or("verification_level", 0ULL);
        std::string ImgPath = OpObj.GetString("path");
        if (ImgPath.empty()) ImgPath = "\\SystemRoot\\System32\\ntdll.dll";
        const uint32_t Invoked = SeImageVerifyManager::DispatchCallbacks(Uc, ImgType, VerifyLevel, ToWideAsciiSys(ImgPath));
        Rec.Status = (Invoked > 0) ? 0u : (uint32_t)STATUS_NOT_IMPLEMENTED;
        Rec.Information = (uint64_t)Invoked;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = Invoked;
        Logger::Log("{GRN}[REPLAY] fire_se_image_verify: img_type=%u level=%u invoked=%u -> status=0x%08x{RESET}\n",
            ImgType, VerifyLevel, Invoked, (unsigned)Rec.Status);
    } else if (Op == "fire_bugcheck_reason") {
        bool DummyFound = false;
        const uint32_t Reason = (uint32_t)OpObj.GetU64Or("reason", 0xFFFFFFFFULL);
        const bool IncludeLegacy = OpObj.GetBoolOrInt("include_legacy", false, DummyFound);
        const uint32_t Invoked = KeDispatchBugCheckReasonCallbacks(Uc, Reason, IncludeLegacy);
        Rec.Status = (Invoked > 0) ? 0u : (uint32_t)STATUS_NOT_IMPLEMENTED;
        Rec.Information = (uint64_t)Invoked;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = Invoked;
        Logger::Log("{GRN}[REPLAY] fire_bugcheck_reason: reason=0x%x legacy=%d invoked=%u -> status=0x%08x{RESET}\n",
            Reason, IncludeLegacy ? 1 : 0, Invoked, (unsigned)Rec.Status);
    } else if (Op == "tick_timers") {
        int64_t Delta100Ns = 0;
        if (OpObj.Contains("delta_100ns")) {
            Delta100Ns = (int64_t)OpObj.GetU64Or("delta_100ns", 0ULL);
        } else {
            int64_t Ms = (int64_t)OpObj.GetU64Or("ms", 100ULL);
            Delta100Ns = Ms * 10000LL;
        }
        DWORD WaitMs = (DWORD)OpObj.GetU64Or("wait_ms", 500ULL);
        AdvanceVirtualSleep100Ns(Delta100Ns);
        KeDrainDueTimersOnClockAdvance(WaitMs);
        Rec.Status = 0u;
        Rec.Information = (uint64_t)Delta100Ns;
        Logger::Log("{GRN}[REPLAY] tick_timers: delta_100ns=%lld wait_ms=%u{RESET}\n",
            (long long)Delta100Ns, (unsigned)WaitMs);
    } else if (Op == "flush_dpcs") {
        h_KeFlushQueuedDpcs();
        Rec.Status = 0u;
        Logger::Log("{GRN}[REPLAY] flush_dpcs -> OK{RESET}\n");
    } else if (Op == "set_ci_policy") {
        bool DummyFound = false;
        const bool Reset = OpObj.GetBoolOrInt("reset", false, DummyFound);
        const bool Ok = CiPolicy::ApplyConfigObject(OpObj, Reset);
        Rec.Status = Ok ? 0u : (uint32_t)STATUS_INVALID_PARAMETER;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = Rec.Status;
        Logger::Log("{GRN}[REPLAY] set_ci_policy: reset=%d -> status=0x%08x{RESET}\n",
            Reset ? 1 : 0, (unsigned)Rec.Status);
    } else if (Op == "set_kusd") {
        uint8_t* Kusd = (uint8_t*)UnicornMem::UcToHost(KUSD_BASE_UC);
        if (!Kusd) {
            Rec.Status = (uint32_t)STATUS_UNSUCCESSFUL;
        } else {
            const bool AnyField = OpObj.Contains("tick_count_multiplier") ||
                OpObj.Contains("tick_count_quad") || OpObj.Contains("cookie") ||
                OpObj.Contains("interrupt_time") || OpObj.Contains("system_time");
            bool FoundFreeze = false;
            bool Freeze = OpObj.GetBoolOrInt("freeze", AnyField, FoundFreeze);
            SetKusdFrozen(Freeze);
            uint64_t TickQuadOut = (uint64_t)ReadKSystemTime((const volatile uint8_t*)(Kusd + 0x320));
            if (OpObj.Contains("tick_count_multiplier")) {
                uint32_t Mult = (uint32_t)OpObj.GetU64Or("tick_count_multiplier", 0ULL);
                WriteLe<uint32_t>(Kusd + 0x004, Mult);
            }
            if (OpObj.Contains("tick_count_quad")) {
                uint64_t Tq = OpObj.GetU64Or("tick_count_quad", 0ULL);
                WriteKSystemTime((volatile uint8_t*)(Kusd + 0x320), (int64_t)Tq);
                WriteLe<uint32_t>(Kusd + 0x000, (uint32_t)(Tq & 0xFFFFFFFFULL));
                TickQuadOut = Tq;
            }
            if (OpObj.Contains("cookie")) {
                uint32_t Cookie = (uint32_t)OpObj.GetU64Or("cookie", 0ULL);
                WriteLe<uint32_t>(Kusd + 0x330, Cookie);
            }
            if (OpObj.Contains("interrupt_time")) {
                int64_t It = (int64_t)OpObj.GetU64Or("interrupt_time", 0ULL);
                WriteKSystemTime((volatile uint8_t*)(Kusd + 0x008), It);
            }
            if (OpObj.Contains("system_time")) {
                int64_t St = (int64_t)OpObj.GetU64Or("system_time", 0ULL);
                WriteKSystemTime((volatile uint8_t*)(Kusd + 0x014), St);
            }
            Rec.Status = 0u;
            Rec.Information = TickQuadOut;
            Logger::Log("{GRN}[REPLAY] set_kusd: freeze=%d tick_mult=0x%x tick_quad=0x%llx cookie=0x%x{RESET}\n",
                Freeze ? 1 : 0, (unsigned)ReadLe<uint32_t>(Kusd + 0x004),
                (unsigned long long)TickQuadOut, (unsigned)ReadLe<uint32_t>(Kusd + 0x330));
        }
    } else if (Op == "run_worker" || Op == "tick_workers") {
        uint64_t FilterTid = (Op == "run_worker") ? OpObj.GetU64Or("tid", 0ULL) : 0ULL;
        uint64_t StartVa = 0ULL;
        if (Op == "run_worker") {
            if (OpObj.Contains("start_va")) {
                StartVa = OpObj.GetU64Or("start_va", 0ULL);
            } else if (OpObj.Contains("start_rva")) {
                uint64_t Rva = OpObj.GetU64Or("start_rva", 0ULL);
                if (Rva != 0ULL) StartVa = DRIVER_BASE_UC + Rva;
            }
        }
        uint64_t CtxVal = (Op == "run_worker") ? OpObj.GetU64Or("context", 0ULL) : 0ULL;
        uint32_t TimeoutMs = (uint32_t)OpObj.GetU64Or("timeout_ms", 1500ULL);
        uint32_t Completed = 0;
        uint32_t Launched = UnicornThread::TickWorkers(FilterTid, StartVa, CtxVal, TimeoutMs, Completed);
        Rec.Status = (Launched > 0) ? 0u : (uint32_t)STATUS_NOT_FOUND;
        Rec.Information = ((uint64_t)Launched << 32) | (uint64_t)Completed;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = Launched;
        Logger::Log("{GRN}[REPLAY] %s: launched=%u completed=%u timeout_ms=%u{RESET}\n",
            Op.c_str(), (unsigned)Launched, (unsigned)Completed, (unsigned)TimeoutMs);
    }

    QueryPerformanceCounter(&T1);
    Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
    KevlarTelemetry::RecordIoctlReplay(Rec);
    return true;
}

} // namespace KevlarSnapshot::detail
