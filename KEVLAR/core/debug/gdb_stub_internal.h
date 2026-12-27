#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "core/debug/gdb_stub.h"
#include "core/debug/gdb_stub_regs.h"
#include "core/debug/gdb_stub_commands.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace GdbStub::internal {

extern SOCKET gListenSock;
extern SOCKET gClientSock;
extern bool gWsaInit;
extern std::atomic<bool> gActive;
extern std::atomic<bool> gHasWatchpoints;
extern std::atomic<bool> gInCommandLoop;
extern std::atomic<bool> gWorldStopRequested;
extern bool gNoAckMode;
extern std::atomic<uint64_t> gBpBloomMask;

extern std::mutex gTrapMutex;
extern std::mutex gStateMutex;
extern std::condition_variable gWorldStopCv;
extern std::unordered_set<uint64_t> gBreakpoints;
extern std::vector<detail::WatchpointEntry> gWatchpoints;
extern std::unordered_map<uc_engine*, detail::AttachedEngineState> gEngines;
extern uint64_t gNextGdbTid;
extern uint64_t gSelectedGeneralTid;
extern long long gSelectedContTid;

void RebuildBloomLocked();
void EnsureHooksOnEngineLocked(detail::AttachedEngineState& Entry);
void SyncWatchpointHooksLocked();
uint64_t GetOrRegisterEngineTidLocked(uc_engine* Uc, uint64_t PreferredTid = 0);
uc_engine* ResolveTargetEngineLocked(
    uc_engine* FallbackUc,
    bool* OutHasRipOverride = nullptr,
    uint64_t* OutRipOverride = nullptr);
bool AllPeersQuiescedLocked(uc_engine* TrapUc);
bool ParkEngineIfStopped(
    uc_engine* Uc,
    uint64_t CurAddr,
    bool* OutSteppedFromPark = nullptr,
    bool* OutRedirected = nullptr);

bool SendPacket(const std::string& Payload);
bool RecvPacket(std::string& OutPayload, bool& OutCtrlC);

void CommandLoop(
    uc_engine* Uc,
    uint64_t TrapRip,
    bool SendStopSignal,
    uint8_t SignalNo,
    bool WillReenterCodeHook,
    detail::WatchStopKind WatchKind = detail::WatchStopKind::None,
    uint64_t WatchHitAddr = 0,
    bool* OutRedirectedRip = nullptr,
    uint64_t* OutNewRip = nullptr,
    bool* OutRipExplicitlyWritten = nullptr);

} // namespace GdbStub::internal
