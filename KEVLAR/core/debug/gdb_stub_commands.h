#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>
#include <string>

namespace GdbStub::detail {

bool ReadGuestBytesForGdb(uc_engine* TargetUc, uint64_t Addr, uint8_t* OutBuf, size_t Len);
bool WriteGuestBytesForGdb(uc_engine* TargetUc, uint64_t Addr, const uint8_t* InBuf, size_t Len);

std::string HandleGdbMemReadPacket(uc_engine* TargetUc, const char* Args);
std::string HandleGdbMemWritePacket(uc_engine* TargetUc, const char* Args);
std::string HandleGdbBinaryMemWritePacket(uc_engine* TargetUc, const std::string& Pkt);
std::string HandleGdbMonitorPacket(uc_engine* TargetUc, const std::string& Pkt, uc_engine* TrapUc = nullptr);
bool TryHandleGdbQueryPacket(const std::string& Pkt, uint64_t TrapTid, uc_engine* TargetUc, bool& InOutNoAckMode, std::string& OutResp, uc_engine* TrapUc = nullptr);

} // namespace GdbStub::detail
