#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/kevlar_telemetry.h"
#include "api/io/flt_filter.h"
#include <Logger/Logger.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace KevlarSnapshot::detail {
namespace {

std::vector<uint8_t> ParseFltHexBytes(const std::string& Hex) {
    std::vector<uint8_t> Out;
    for (size_t I = 0; I + 1 < Hex.size();) {
        if (Hex[I] == ' ' || Hex[I] == '\t') { I++; continue; }
        char ByteStr[3] = { Hex[I], Hex[I + 1], 0 };
        Out.push_back((uint8_t)strtoul(ByteStr, nullptr, 16));
        I += 2;
    }
    return Out;
}

std::wstring ToWideAscii(const std::string& S) {
    std::wstring W;
    W.reserve(S.size());
    for (char C : S) W.push_back((wchar_t)(unsigned char)C);
    return W;
}

std::string BytesToHex(const std::vector<uint8_t>& Bytes, size_t MaxBytes) {
    std::string Hex;
    size_t Limit = (Bytes.size() < MaxBytes) ? Bytes.size() : MaxBytes;
    char Buf[3] = {};
    for (size_t I = 0; I < Limit; ++I) {
        sprintf_s(Buf, "%02x", Bytes[I]);
        Hex += Buf;
    }
    return Hex;
}

} // namespace

bool TryHandleFltReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq) {
    (void)Uc;
    if (Op != "fire_flt_op" && Op != "flt_connect_port" && Op != "flt_send_message" && Op != "flt_disconnect_port") {
        return false;
    }

    LARGE_INTEGER T0, T1;
    QueryPerformanceCounter(&T0);
    KevlarTelemetry::IoctlReplayRecord Rec;
    Rec.Op = Op;

    if (Op == "fire_flt_op") {
        uint8_t Major = (uint8_t)OpObj.GetU64Or("major", 0ULL);
        uint8_t Minor = (uint8_t)OpObj.GetU64Or("minor", 0ULL);
        uint32_t Flags = (uint32_t)OpObj.GetU64Or("flags", 0ULL);
        std::string RawPath = OpObj.GetString("path");
        auto Res = FltMgr::DispatchOperation(Major, Minor, Flags, ToWideAscii(RawPath));
        Rec.Status = (uint32_t)Res.Status;
        Rec.Information = ((uint64_t)Res.CallbacksInvoked << 32) | ((uint64_t)Res.PostOpCalled << 16) | (uint64_t)Res.PreOpStatus;
        Logger::Log("{GRN}[REPLAY] fire_flt_op major=%u minor=%u -> status=0x%08x pre=%u post=%u cbs=%u{RESET}\n",
            Major, Minor, (uint32_t)Res.Status, Res.PreOpStatus, Res.PostOpCalled, Res.CallbacksInvoked);
    } else if (Op == "flt_connect_port") {
        std::string PortName = OpObj.GetString("port");
        auto CtxBytes = ParseFltHexBytes(OpObj.GetString("in_hex"));
        uint64_t ClientPortUc = 0;
        NTSTATUS St = FltMgr::DispatchPortConnect(ToWideAscii(PortName), CtxBytes, &ClientPortUc);
        Rec.Status = (uint32_t)St;
        Rec.Information = ClientPortUc;
        Rec.BufferUcAddr = ClientPortUc;
        Logger::Log("{GRN}[REPLAY] flt_connect_port '%s' -> status=0x%08x client=0x%llx{RESET}\n",
            PortName.c_str(), (uint32_t)St, ClientPortUc);
    } else if (Op == "flt_send_message") {
        std::string PortName = OpObj.GetString("port");
        uint64_t ClientPortUc = OpObj.GetU64Or("client_port", 0ULL);
        uint32_t OutLen = (uint32_t)OpObj.GetU64Or("out_len", 256ULL);
        auto InBytes = ParseFltHexBytes(OpObj.GetString("in_hex"));
        auto MsgRes = FltMgr::DispatchPortMessage(ToWideAscii(PortName), ClientPortUc, InBytes, OutLen);
        Rec.Status = (uint32_t)MsgRes.Status;
        Rec.Information = MsgRes.ReturnLength;
        if (!MsgRes.ReplyBytes.empty()) {
            Rec.OutputHeadHex = BytesToHex(MsgRes.ReplyBytes, 32u);
            Rec.OutputFullHex = BytesToHex(MsgRes.ReplyBytes, 4096u);
            if (MsgRes.ReplyBytes.size() >= 4u) {
                Rec.HasOutputU32 = true;
                Rec.OutputU32 = (uint32_t)MsgRes.ReplyBytes[0] |
                    ((uint32_t)MsgRes.ReplyBytes[1] << 8) |
                    ((uint32_t)MsgRes.ReplyBytes[2] << 16) |
                    ((uint32_t)MsgRes.ReplyBytes[3] << 24);
            }
        }
        Logger::Log("{GRN}[REPLAY] flt_send_message '%s' -> status=0x%08x ret_len=%u{RESET}\n",
            PortName.c_str(), (uint32_t)MsgRes.Status, MsgRes.ReturnLength);
    } else if (Op == "flt_disconnect_port") {
        std::string PortName = OpObj.GetString("port");
        uint64_t ClientPortUc = OpObj.GetU64Or("client_port", 0ULL);
        NTSTATUS St = FltMgr::DispatchPortDisconnect(ToWideAscii(PortName), ClientPortUc);
        Rec.Status = (uint32_t)St;
        Logger::Log("{GRN}[REPLAY] flt_disconnect_port '%s' -> status=0x%08x{RESET}\n",
            PortName.c_str(), (uint32_t)St);
    }

    QueryPerformanceCounter(&T1);
    Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
    KevlarTelemetry::RecordIoctlReplay(Rec);
    return true;
}

} // namespace KevlarSnapshot::detail
