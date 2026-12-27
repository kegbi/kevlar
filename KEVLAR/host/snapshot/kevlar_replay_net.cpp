#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/kevlar_telemetry.h"
#include "api/net/net_wfp_wsk.h"
#include <Logger/Logger.h>
#include <cstdlib>
#include <string>
#include <vector>

namespace KevlarSnapshot::detail {
namespace {

std::vector<uint8_t> ParseNetHexBytes(const std::string& Hex) {
    std::vector<uint8_t> Out;
    for (size_t I = 0; I + 1 < Hex.size();) {
        if (Hex[I] == ' ' || Hex[I] == '\t') { I++; continue; }
        char ByteStr[3] = { Hex[I], Hex[I + 1], 0 };
        Out.push_back((uint8_t)strtoul(ByteStr, nullptr, 16));
        I += 2;
    }
    return Out;
}

} // namespace

bool TryHandleNetReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq) {
    (void)Uc;
    if (Op != "fire_wfp_classify") {
        return false;
    }

    LARGE_INTEGER T0, T1;
    QueryPerformanceCounter(&T0);
    KevlarTelemetry::IoctlReplayRecord Rec;
    Rec.Op = Op;

    uint32_t CalloutId = (uint32_t)OpObj.GetU64Or("callout_id", 1ULL);
    uint16_t LayerId = (uint16_t)OpObj.GetU64Or("layer_id", 0ULL);
    uint64_t FlowContext = OpObj.GetU64Or("flow_context", 0ULL);
    auto Payload = ParseNetHexBytes(OpObj.GetString("in_hex"));

    auto Res = NetWfpWsk::DispatchClassify(CalloutId, LayerId, FlowContext, Payload);
    Rec.Status = (uint32_t)Res.Status;
    Rec.ActionType = Res.ActionType;
    Rec.Rights = Res.Rights;
    Rec.HasClassifyResult = true;
    Rec.HasOutputU32 = true;
    Rec.OutputU32 = Res.ActionType;
    Rec.Information = ((uint64_t)Res.ActionType << 32) | (uint64_t)Res.Rights;

    Logger::Log("{GRN}[REPLAY] fire_wfp_classify callout=%u layer=%u -> status=0x%08x action=0x%08x rights=0x%x invoked=%d{RESET}\n",
        CalloutId, (unsigned)LayerId, (uint32_t)Res.Status, Res.ActionType, Res.Rights, (int)Res.Invoked);

    QueryPerformanceCounter(&T1);
    Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
    KevlarTelemetry::RecordIoctlReplay(Rec);
    return true;
}

} // namespace KevlarSnapshot::detail
