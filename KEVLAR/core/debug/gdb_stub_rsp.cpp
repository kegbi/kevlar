#include "core/debug/gdb_stub_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "host/config/config.h"
#include <Logger/Logger.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace GdbStub::internal {

using namespace GdbStub::detail;

void CommandLoop(
    uc_engine* Uc,
    uint64_t TrapRip,
    bool SendStopSignal,
    uint8_t SignalNo,
    bool WillReenterCodeHook,
    WatchStopKind WatchKind,
    uint64_t WatchHitAddr,
    bool* OutRedirectedRip,
    uint64_t* OutNewRip,
    bool* OutRipExplicitlyWritten)
{
    if (OutRedirectedRip) *OutRedirectedRip = false;
    if (OutNewRip) *OutNewRip = TrapRip;
    if (OutRipExplicitlyWritten) *OutRipExplicitlyWritten = false;
    std::unique_lock<std::mutex> TrapGuard(gTrapMutex);
    struct EarlyReleasePauseScope {
        bool Active = true;
        EarlyReleasePauseScope() { BeginHostPauseScope(); }
        void Release() {
            if (Active) {
                Active = false;
                EndHostPauseScope();
            }
        }
        ~EarlyReleasePauseScope() { Release(); }
    } PauseTimer;
    if (!gActive.load(std::memory_order_acquire))
        return;

    struct ScopedLoopFlag {
        bool Active = true;
        ScopedLoopFlag() { gInCommandLoop.store(true, std::memory_order_release); }
        void Release() {
            if (Active) {
                Active = false;
                gInCommandLoop.store(false, std::memory_order_release);
                if (gWorldStopRequested.exchange(false, std::memory_order_acq_rel)) {
                    std::lock_guard<std::mutex> SGuard(gStateMutex);
                    gWorldStopCv.notify_all();
                }
            }
        }
        ~ScopedLoopFlag() { Release(); }
    } LoopFlag;

    uint64_t TrapTid = 1;
    {
        std::unique_lock<std::mutex> SGuard(gStateMutex);
        TrapTid = GetOrRegisterEngineTidLocked(Uc);
        gSelectedGeneralTid = TrapTid;
        gSelectedContTid = -1;
        gWorldStopRequested.store(true, std::memory_order_release);
        for (auto& [EUc, St] : gEngines) {
            (void)EUc;
            St.HoldStopped = false;
        }
        auto SelfIt = gEngines.find(Uc);
        if (SelfIt != gEngines.end()) {
            SelfIt->second.Parked = true;
            SelfIt->second.ParkedRip = TrapRip;
        }
        gWorldStopCv.wait_for(SGuard, std::chrono::milliseconds(500), [&]() {
            return AllPeersQuiescedLocked(Uc) || KevlarGlobal::StopRequested || !gActive.load(std::memory_order_acquire);
        });
    }

    if (SendStopSignal) {
        char SigBuf[96] = {};
        if (WatchKind == WatchStopKind::Write) {
            snprintf(SigBuf, sizeof(SigBuf), "T%02xwatch:%llx;thread:%llx;",
                (unsigned)SignalNo, (unsigned long long)WatchHitAddr, (unsigned long long)TrapTid);
        } else if (WatchKind == WatchStopKind::Read) {
            snprintf(SigBuf, sizeof(SigBuf), "T%02xrwatch:%llx;thread:%llx;",
                (unsigned)SignalNo, (unsigned long long)WatchHitAddr, (unsigned long long)TrapTid);
        } else if (WatchKind == WatchStopKind::Access) {
            snprintf(SigBuf, sizeof(SigBuf), "T%02xawatch:%llx;thread:%llx;",
                (unsigned)SignalNo, (unsigned long long)WatchHitAddr, (unsigned long long)TrapTid);
        } else {
            snprintf(SigBuf, sizeof(SigBuf), "T%02xthread:%llx;",
                (unsigned)SignalNo, (unsigned long long)TrapTid);
        }
        if (!SendPacket(SigBuf)) {
            gActive.store(false, std::memory_order_release);
            return;
        }
    }

    bool RipModified = false;
    uint64_t UpdatedRip = TrapRip;
    bool ResumeAsSingleStep = false;
    bool UsedExplicitVCont = false;
    bool HoldTrapEngineStopped = false;

    for (;;) {
        std::string Pkt;
        bool CtrlC = false;
        if (!RecvPacket(Pkt, CtrlC)) {
            Logger::Log("{YEL}[GDB] Client disconnected{RESET}\n");
            gActive.store(false, std::memory_order_release);
            return;
        }
        if (CtrlC) {
            char IntBuf[32] = {};
            snprintf(IntBuf, sizeof(IntBuf), "T02thread:%llx;", (unsigned long long)TrapTid);
            SendPacket(IntBuf);
            continue;
        }
        if (Pkt.empty()) continue;

        const char Op = Pkt[0];
        if (Op == '?') {
            char LastSigBuf[16] = {};
            snprintf(LastSigBuf, sizeof(LastSigBuf), "S%02x", (unsigned)(SignalNo ? SignalNo : 5u));
            SendPacket(LastSigBuf);
        } else if (Pkt == "qfThreadInfo") {
            std::vector<uint64_t> Tids;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                for (const auto& [EUc, St] : gEngines) {
                    (void)EUc;
                    Tids.push_back(St.GdbTid);
                }
            }
            if (Tids.empty()) Tids.push_back(1);
            std::sort(Tids.begin(), Tids.end());
            std::string Resp = "m";
            for (size_t I = 0; I < Tids.size(); ++I) {
                char TBuf[24] = {};
                snprintf(TBuf, sizeof(TBuf), "%s%llx", (I == 0) ? "" : ",", (unsigned long long)Tids[I]);
                Resp += TBuf;
            }
            SendPacket(Resp);
        } else if (Op == 'q' || Op == 'Q') {
            uc_engine* TargetUc = Uc;
            { std::lock_guard<std::mutex> SGuard(gStateMutex); TargetUc = ResolveTargetEngineLocked(Uc); }
            std::string QueryResp;
            if (TryHandleGdbQueryPacket(Pkt, TrapTid, TargetUc, gNoAckMode, QueryResp, Uc)) {
                SendPacket(QueryResp);
            } else {
                SendPacket("");
            }
        } else if (Op == 'T') {
            uint64_t QueryTid = strtoull(Pkt.c_str() + 1, nullptr, 16);
            bool Alive = false;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                for (const auto& [EUc, St] : gEngines) {
                    (void)EUc;
                    if (St.GdbTid == QueryTid) { Alive = true; break; }
                }
            }
            SendPacket(Alive ? "OK" : "E22");
        } else if (Op == 'H') {
            if (Pkt.size() >= 3 && (Pkt[1] == 'g' || Pkt[1] == 'c')) {
                const char* TidStr = Pkt.c_str() + 2;
                const char* Dot = strchr(TidStr, '.');
                if (Dot) TidStr = Dot + 1;
                long long ReqTid = strtoll(TidStr, nullptr, 16);
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                if (Pkt[1] == 'g') {
                    gSelectedGeneralTid = (ReqTid <= 0) ? TrapTid : (uint64_t)ReqTid;
                } else {
                    gSelectedContTid = ReqTid;
                }
            }
            SendPacket("OK");
        } else if (Pkt == "vCont?") {
            SendPacket("vCont;c;C;s;S");
        } else if (Op == 'g') {
            uc_engine* TargetUc = Uc;
            bool HasPeerRip = false;
            uint64_t PeerRip = 0;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                TargetUc = ResolveTargetEngineLocked(Uc, &HasPeerRip, &PeerRip);
            }
            std::string Out;
            Out.reserve(900);
            uint64_t EffectiveTrapRip = RipModified ? UpdatedRip : TrapRip;
            for (int I = 0; I < kTotalGdbRegs; ++I) {
                AppendRegHex(Out, TargetUc, I, Uc, EffectiveTrapRip, HasPeerRip, PeerRip);
            }
            SendPacket(Out);
        } else if (Op == 'G') {
            uc_engine* TargetUc = Uc;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                TargetUc = ResolveTargetEngineLocked(Uc);
            }
            const char* Hex = Pkt.c_str() + 1;
            size_t RemLen = Pkt.size() - 1;
            size_t Cursor = 0;
            bool PeerRipChanged = false;
            uint64_t PeerNewRip = 0;
            for (int I = 0; I < kTotalGdbRegs; ++I) {
                int W = RegWidthBytes(I);
                if (Cursor + (size_t)(W * 2) > RemLen) break;
                WriteRegFromHex(TargetUc, I, Hex + Cursor, Uc, RipModified, UpdatedRip, &PeerRipChanged, &PeerNewRip);
                Cursor += (size_t)(W * 2);
            }
            if (PeerRipChanged && TargetUc != Uc) {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                auto It = gEngines.find(TargetUc);
                if (It != gEngines.end()) {
                    It->second.HasPendingRedirect = true;
                    It->second.PendingRedirectRip = PeerNewRip;
                }
            }
            SendPacket("OK");
        } else if (Op == 'p') {
            uc_engine* TargetUc = Uc;
            bool HasPeerRip = false;
            uint64_t PeerRip = 0;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                TargetUc = ResolveTargetEngineLocked(Uc, &HasPeerRip, &PeerRip);
            }
            int RegIdx = (int)strtol(Pkt.c_str() + 1, nullptr, 16);
            if (RegIdx >= 0 && RegIdx < kTotalGdbRegs) {
                std::string Out;
                uint64_t EffectiveTrapRip = RipModified ? UpdatedRip : TrapRip;
                AppendRegHex(Out, TargetUc, RegIdx, Uc, EffectiveTrapRip, HasPeerRip, PeerRip);
                SendPacket(Out);
            } else {
                SendPacket("E22");
            }
        } else if (Op == 'P') {
            uc_engine* TargetUc = Uc;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                TargetUc = ResolveTargetEngineLocked(Uc);
            }
            char* Eq = nullptr;
            int RegIdx = (int)strtol(Pkt.c_str() + 1, &Eq, 16);
            if (Eq && *Eq == '=' && RegIdx >= 0 && RegIdx < kTotalGdbRegs) {
                int W = RegWidthBytes(RegIdx);
                bool PeerRipChanged = false;
                uint64_t PeerNewRip = 0;
                if (strlen(Eq + 1) >= (size_t)(W * 2) &&
                    WriteRegFromHex(TargetUc, RegIdx, Eq + 1, Uc, RipModified, UpdatedRip, &PeerRipChanged, &PeerNewRip)) {
                    if (PeerRipChanged && TargetUc != Uc) {
                        std::lock_guard<std::mutex> SGuard(gStateMutex);
                        auto It = gEngines.find(TargetUc);
                        if (It != gEngines.end()) {
                            It->second.HasPendingRedirect = true;
                            It->second.PendingRedirectRip = PeerNewRip;
                        }
                    }
                    SendPacket("OK");
                } else {
                    SendPacket("E22");
                }
            } else {
                SendPacket("E22");
            }
        } else if (Op == 'm') {
            uc_engine* TargetUc = Uc;
            { std::lock_guard<std::mutex> SGuard(gStateMutex); TargetUc = ResolveTargetEngineLocked(Uc); }
            SendPacket(HandleGdbMemReadPacket(TargetUc, Pkt.c_str() + 1));
        } else if (Op == 'M') {
            uc_engine* TargetUc = Uc;
            { std::lock_guard<std::mutex> SGuard(gStateMutex); TargetUc = ResolveTargetEngineLocked(Uc); }
            SendPacket(HandleGdbMemWritePacket(TargetUc, Pkt.c_str() + 1));
        } else if (Op == 'X') {
            uc_engine* TargetUc = Uc;
            { std::lock_guard<std::mutex> SGuard(gStateMutex); TargetUc = ResolveTargetEngineLocked(Uc); }
            SendPacket(HandleGdbBinaryMemWritePacket(TargetUc, Pkt));
        } else if ((Op == 'Z' || Op == 'z') && Pkt.size() > 3 && Pkt[2] == ',') {
            char KindCh = Pkt[1];
            char* Comma2 = nullptr;
            uint64_t Addr = strtoull(Pkt.c_str() + 3, &Comma2, 16);
            uint64_t Span = (Comma2 && *Comma2 == ',') ? strtoull(Comma2 + 1, nullptr, 16) : 1ULL;
            if (Span == 0) Span = 1ULL;

            if (KindCh == '0' || KindCh == '1') {
                {
                    std::lock_guard<std::mutex> SGuard(gStateMutex);
                    if (Op == 'Z') gBreakpoints.insert(Addr);
                    else gBreakpoints.erase(Addr);
                    RebuildBloomLocked();
                }
                SendPacket("OK");
            } else if (KindCh == '2' || KindCh == '3' || KindCh == '4') {
                uint8_t Mask = (KindCh == '2') ? kWatchWrite
                             : (KindCh == '3') ? kWatchRead
                                               : (uint8_t)(kWatchWrite | kWatchRead);
                {
                    std::lock_guard<std::mutex> SGuard(gStateMutex);
                    if (Op == 'Z') {
                        bool Updated = false;
                        for (auto& Wp : gWatchpoints) {
                            if (Wp.Addr == Addr && Wp.Size == Span && Wp.KindMask == Mask) {
                                Updated = true;
                                break;
                            }
                        }
                        if (!Updated) {
                            gWatchpoints.push_back(WatchpointEntry{ Addr, Span, Mask });
                        }
                    } else {
                        gWatchpoints.erase(
                            std::remove_if(gWatchpoints.begin(), gWatchpoints.end(),
                                [&](const WatchpointEntry& Wp) {
                                    return Wp.Addr == Addr && Wp.Size == Span && Wp.KindMask == Mask;
                                }),
                            gWatchpoints.end());
                    }
                    SyncWatchpointHooksLocked();
                }
                SendPacket("OK");
            } else {
                SendPacket("");
            }
        } else if (Pkt.rfind("vCont;", 0) == 0) {
            std::vector<VContClause> Clauses;
            if (!ParseVContPacket(Pkt, Clauses)) {
                SendPacket("");
                continue;
            }
            UsedExplicitVCont = true;
            const bool ForceRestart = (RipModified && UpdatedRip != TrapRip);
            const uint32_t TrapContSkip = (WillReenterCodeHook && !ForceRestart) ? 1u : 0u;
            const uint32_t TrapStepSkip = (WillReenterCodeHook || ForceRestart) ? 1u : 0u;
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                for (auto& [EUc, St] : gEngines) {
                    VContActionKind Action = VContActionKind::Hold;
                    for (const auto& Cl : Clauses) {
                        if (Cl.Tid <= 0 || (uint64_t)Cl.Tid == St.GdbTid) {
                            Action = Cl.Kind;
                            break;
                        }
                    }
                    if (Action == VContActionKind::Hold) {
                        St.SingleStep = false;
                        St.SteppedFromPark = false;
                        St.HoldStopped = true;
                        if (EUc == Uc) {
                            HoldTrapEngineStopped = true;
                        }
                    } else if (Action == VContActionKind::Step) {
                        St.SingleStep = true;
                        St.HoldStopped = false;
                        if (EUc == Uc) {
                            St.SkipHooksBeforeTrap = TrapStepSkip;
                            St.SteppedFromPark = false;
                            ResumeAsSingleStep = true;
                        } else {
                            St.SkipHooksBeforeTrap = 0;
                            St.SteppedFromPark = St.Parked;
                        }
                    } else {
                        St.SingleStep = false;
                        St.SteppedFromPark = false;
                        St.HoldStopped = false;
                        if (EUc == Uc) {
                            St.SkipHooksBeforeTrap = TrapContSkip;
                            ResumeAsSingleStep = false;
                        }
                    }
                }
            }
            break;
        } else if (Op == 's') {
            if (Pkt.size() > 1) {
                UpdatedRip = strtoull(Pkt.c_str() + 1, nullptr, 16);
                RipModified = true;
            }
            if (gSelectedContTid > 0 && (uint64_t)gSelectedContTid != TrapTid) {
                UsedExplicitVCont = true;
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                for (auto& [EUc, St] : gEngines) {
                    if (St.GdbTid == (uint64_t)gSelectedContTid) {
                        St.SingleStep = true;
                        St.SteppedFromPark = St.Parked;
                        St.HoldStopped = false;
                    } else {
                        St.SingleStep = false;
                        St.SteppedFromPark = false;
                        St.HoldStopped = true;
                        if (EUc == Uc) HoldTrapEngineStopped = true;
                    }
                }
            }
            ResumeAsSingleStep = true;
            break;
        } else if (Op == 'c') {
            if (Pkt.size() > 1) {
                UpdatedRip = strtoull(Pkt.c_str() + 1, nullptr, 16);
                RipModified = true;
            }
            ResumeAsSingleStep = false;
            break;
        } else if (Op == 'D') {
            SendPacket("OK");
            {
                std::lock_guard<std::mutex> SGuard(gStateMutex);
                gBreakpoints.clear();
                gWatchpoints.clear();
                SyncWatchpointHooksLocked();
                RebuildBloomLocked();
                for (auto& [EUc, St] : gEngines) {
                    (void)EUc;
                    St.SingleStep = false;
                    St.SteppedFromPark = false;
                    St.HoldStopped = false;
                    St.Parked = false;
                    St.SkipHooksBeforeTrap = 0;
                }
            }
            gActive.store(false, std::memory_order_release);
            gWorldStopRequested.store(false, std::memory_order_release);
            gWorldStopCv.notify_all();
            return;
        } else if (Op == 'k') {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("gdb_kill");
            gActive.store(false, std::memory_order_release);
            gWorldStopRequested.store(false, std::memory_order_release);
            gWorldStopCv.notify_all();
            uc_emu_stop(Uc);
            return;
        } else {
            SendPacket("");
        }
    }

    const bool ForceRestartAtNewRip = (RipModified && UpdatedRip != TrapRip);
    if (OutRipExplicitlyWritten) *OutRipExplicitlyWritten = RipModified;
    if (RipModified && OutNewRip) *OutNewRip = UpdatedRip;
    const uint32_t SkipCount = ResumeAsSingleStep
        ? ((WillReenterCodeHook || ForceRestartAtNewRip) ? 1u : 0u)
        : ((WillReenterCodeHook && !ForceRestartAtNewRip) ? 1u : 0u);
    {
        std::lock_guard<std::mutex> SGuard(gStateMutex);
        if (!UsedExplicitVCont) {
            for (auto& [EUc, St] : gEngines) {
                St.HoldStopped = false;
                if (EUc == Uc) {
                    St.SingleStep = ResumeAsSingleStep;
                    St.SkipHooksBeforeTrap = SkipCount;
                    St.Parked = false;
                } else {
                    St.SingleStep = false;
                    St.SteppedFromPark = false;
                }
            }
        } else {
            auto It = gEngines.find(Uc);
            if (It != gEngines.end() && !HoldTrapEngineStopped) {
                It->second.Parked = false;
            }
        }
        gWorldStopRequested.store(false, std::memory_order_release);
        gWorldStopCv.notify_all();
    }

    // End both the command-loop flag and host pause scope BEFORE parking this thread under vCont
    // thread-specific resume so peer threads observe IsPaused()==false (working sleeps, timers,
    // watchpoints, Ctrl-C, and active virtual clock) rather than a still-paused debugger state.
    LoopFlag.Release();
    PauseTimer.Release();

    if (HoldTrapEngineStopped) {
        TrapGuard.unlock();
        ParkEngineIfStopped(Uc, ForceRestartAtNewRip ? UpdatedRip : TrapRip);
    }

    if (ForceRestartAtNewRip) {
        if (OutRedirectedRip) *OutRedirectedRip = true;
        if (OutNewRip) *OutNewRip = UpdatedRip;
        uc_reg_write(Uc, UC_X86_REG_RIP, &UpdatedRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = UpdatedRip;
        uc_emu_stop(Uc);
    }
}

} // namespace GdbStub::internal
