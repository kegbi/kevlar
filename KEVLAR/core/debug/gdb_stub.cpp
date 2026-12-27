#include "core/debug/gdb_stub_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace GdbStub {

namespace internal {

using namespace GdbStub::detail;

SOCKET gListenSock = INVALID_SOCKET;
SOCKET gClientSock = INVALID_SOCKET;
bool gWsaInit = false;
std::atomic<bool> gActive{false};
std::atomic<bool> gHasWatchpoints{false};
std::atomic<bool> gInCommandLoop{false};
std::atomic<bool> gWorldStopRequested{false};
bool gNoAckMode = false;
std::atomic<uint64_t> gBpBloomMask{0};
static RspSocketReader gRspReader;

std::mutex gTrapMutex;
std::mutex gStateMutex;
std::condition_variable gWorldStopCv;
std::unordered_set<uint64_t> gBreakpoints;
std::vector<WatchpointEntry> gWatchpoints;
std::unordered_map<uc_engine*, AttachedEngineState> gEngines;
uint64_t gNextGdbTid = 2;
uint64_t gSelectedGeneralTid = 1;
long long gSelectedContTid = -1;

static void OnGdbCodeHook(uc_engine* Uc, uint64_t Addr, uint32_t Size, void*);
static void OnGdbMemWatchHook(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void*);


void RebuildBloomLocked() {
    uint64_t Mask = 0;
    for (uint64_t Addr : gBreakpoints) {
        Mask |= (1ULL << ((Addr >> 2) & 63ULL));
    }
    gBpBloomMask.store(Mask, std::memory_order_release);
}

void EnsureHooksOnEngineLocked(AttachedEngineState& Entry) {
    if (!Entry.Uc)
        return;
    if (!Entry.CodeHook) {
        uc_hook_add(Entry.Uc, &Entry.CodeHook, UC_HOOK_CODE, (void*)OnGdbCodeHook, nullptr, 1, 0);
    }
    if (!gWatchpoints.empty()) {
        if (!Entry.MemHook) {
            uc_hook_add(Entry.Uc, &Entry.MemHook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)OnGdbMemWatchHook, nullptr, 1, 0);
        }
    } else if (Entry.MemHook) {
        uc_hook_del(Entry.Uc, Entry.MemHook);
        Entry.MemHook = 0;
    }
}

void SyncWatchpointHooksLocked() {
    const bool WantHook = !gWatchpoints.empty();
    gHasWatchpoints.store(WantHook, std::memory_order_release);
    for (auto& [EUc, Entry] : gEngines) {
        (void)EUc;
        if (WantHook) {
            if (!Entry.MemHook && Entry.Uc) {
                uc_hook_add(Entry.Uc, &Entry.MemHook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)OnGdbMemWatchHook, nullptr, 1, 0);
            }
        } else if (Entry.MemHook && Entry.Uc) {
            uc_hook_del(Entry.Uc, Entry.MemHook);
            Entry.MemHook = 0;
        }
    }
}

uint64_t GetOrRegisterEngineTidLocked(uc_engine* Uc, uint64_t PreferredTid) {
    auto It = gEngines.find(Uc);
    if (It != gEngines.end()) {
        if (PreferredTid > 1 && It->second.GdbTid != PreferredTid && Uc != UnicornEmu::PrimaryEngine) {
            bool Taken = false;
            for (const auto& [OtherUc, St] : gEngines) {
                if (OtherUc != Uc && St.GdbTid == PreferredTid) { Taken = true; break; }
            }
            if (!Taken) {
                It->second.GdbTid = PreferredTid;
                if (PreferredTid >= gNextGdbTid) gNextGdbTid = PreferredTid + 1;
            }
        }
        if (gActive.load(std::memory_order_acquire) || KevlarGlobal::GdbPort != 0) {
            EnsureHooksOnEngineLocked(It->second);
        }
        return It->second.GdbTid;
    }

    uint64_t AssignedTid = 1;
    if (Uc == UnicornEmu::PrimaryEngine || gEngines.empty()) {
        bool Tid1Taken = false;
        for (const auto& [OtherUc, St] : gEngines) {
            (void)OtherUc;
            if (St.GdbTid == 1) { Tid1Taken = true; break; }
        }
        AssignedTid = Tid1Taken ? gNextGdbTid++ : 1;
    } else if (PreferredTid > 1) {
        bool Taken = false;
        for (const auto& [OtherUc, St] : gEngines) {
            (void)OtherUc;
            if (St.GdbTid == PreferredTid) { Taken = true; break; }
        }
        AssignedTid = Taken ? gNextGdbTid++ : PreferredTid;
        if (AssignedTid >= gNextGdbTid) gNextGdbTid = AssignedTid + 1;
    } else {
        AssignedTid = gNextGdbTid++;
    }

    AttachedEngineState Entry{};
    Entry.Uc = Uc;
    Entry.GdbTid = AssignedTid;
    if (gActive.load(std::memory_order_acquire) || KevlarGlobal::GdbPort != 0) {
        EnsureHooksOnEngineLocked(Entry);
    }
    gEngines[Uc] = Entry;
    return AssignedTid;
}

uc_engine* ResolveTargetEngineLocked(uc_engine* FallbackUc, bool* OutHasRipOverride, uint64_t* OutRipOverride) {
    uc_engine* Chosen = FallbackUc;
    if (gSelectedGeneralTid != 0) {
        for (const auto& [CandUc, St] : gEngines) {
            if (St.GdbTid == gSelectedGeneralTid) {
                Chosen = CandUc;
                break;
            }
        }
    }
    if (OutHasRipOverride && OutRipOverride) {
        *OutHasRipOverride = false;
        *OutRipOverride = 0;
        auto It = gEngines.find(Chosen);
        if (It != gEngines.end()) {
            if (It->second.HasPendingRedirect) {
                *OutHasRipOverride = true;
                *OutRipOverride = It->second.PendingRedirectRip;
            } else if (It->second.Parked && It->second.ParkedRip != 0) {
                *OutHasRipOverride = true;
                *OutRipOverride = It->second.ParkedRip;
            }
        }
    }
    return Chosen;
}

bool AllPeersQuiescedLocked(uc_engine* TrapUc) {
    for (const auto& [EUc, St] : gEngines) {
        if (EUc == TrapUc)
            continue;
        if (St.ActiveInTcg && !St.Parked)
            return false;
    }
    return true;
}

bool ParkEngineIfStopped(uc_engine* Uc, uint64_t CurAddr, bool* OutSteppedFromPark, bool* OutRedirected) {
    if (OutSteppedFromPark) *OutSteppedFromPark = false;
    if (OutRedirected) *OutRedirected = false;
    std::unique_lock<std::mutex> Lock(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It == gEngines.end())
        return false;
    if (!gWorldStopRequested.load(std::memory_order_acquire) && !It->second.HoldStopped)
        return false;
    It->second.Parked = true;
    if (CurAddr != 0)
        It->second.ParkedRip = CurAddr;
    gWorldStopCv.notify_all();
    gWorldStopCv.wait(Lock, [&]() {
        if (!gActive.load(std::memory_order_acquire) || KevlarGlobal::StopRequested)
            return true;
        auto CurIt = gEngines.find(Uc);
        if (CurIt == gEngines.end())
            return true;
        return !gWorldStopRequested.load(std::memory_order_acquire) && !CurIt->second.HoldStopped;
    });
    It = gEngines.find(Uc);
    if (It != gEngines.end()) {
        It->second.Parked = false;
        if (It->second.SteppedFromPark) {
            It->second.SteppedFromPark = false;
            if (OutSteppedFromPark) *OutSteppedFromPark = true;
        }
        if (It->second.HasPendingRedirect) {
            uint64_t NewRip = It->second.PendingRedirectRip;
            It->second.HasPendingRedirect = false;
            It->second.SkipHooksBeforeTrap = 1u;
            Lock.unlock();
            uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
            uc_emu_stop(Uc);
            if (OutRedirected) *OutRedirected = true;
            return true;
        }
    }
    return true;
}


bool SendPacket(const std::string& Payload) { return SendPacketSock(gClientSock, Payload); }
bool RecvPacket(std::string& OutPayload, bool& OutCtrlC) { return RecvPacketSockBuffered(gClientSock, gRspReader, gNoAckMode, OutPayload, OutCtrlC); }

static void OnGdbCodeHook(uc_engine* Uc, uint64_t Addr, uint32_t Size, void*) {
    (void)Size;
    if (!gActive.load(std::memory_order_relaxed))
        return;

    if (gWorldStopRequested.load(std::memory_order_acquire)) {
        bool SteppedFromPark = false;
        bool Redirected = false;
        if (ParkEngineIfStopped(Uc, Addr, &SteppedFromPark, &Redirected)) {
            if (Redirected || SteppedFromPark || !gActive.load(std::memory_order_relaxed))
                return;
        }
    }

    // Poll non-blocking Ctrl-C every ~4096 blocks
    static std::atomic<uint32_t> PollCounter{0};
    if (((PollCounter.fetch_add(1, std::memory_order_relaxed) + 1u) & 0xFFFu) == 0u &&
        gClientSock != INVALID_SOCKET &&
        !gInCommandLoop.load(std::memory_order_relaxed)) {
        std::unique_lock<std::mutex> TryTrap(gTrapMutex, std::try_to_lock);
        if (TryTrap.owns_lock() && gClientSock != INVALID_SOCKET) {
            if (gRspReader.PeekCtrlC(gClientSock)) {
                TryTrap.unlock();
                CommandLoop(Uc, Addr, true, 2, /*WillReenterCodeHook=*/false);
                return;
            }
        }
    }

    bool DoStepTrap = false;
    bool DoBpTrap = false;
    const uint64_t Bloom = gBpBloomMask.load(std::memory_order_relaxed);
    const bool MaybeBp = (Bloom & (1ULL << ((Addr >> 2) & 63ULL))) != 0ULL;

    {
        std::unique_lock<std::mutex> SGuard(gStateMutex);
        auto It = gEngines.find(Uc);
        if (It != gEngines.end()) {
            if (It->second.HoldStopped) {
                SGuard.unlock();
                bool SteppedFromPark = false;
                bool Redirected = false;
                ParkEngineIfStopped(Uc, Addr, &SteppedFromPark, &Redirected);
                if (Redirected || SteppedFromPark || !gActive.load(std::memory_order_relaxed))
                    return;
                SGuard.lock();
                It = gEngines.find(Uc);
            }
            if (It != gEngines.end()) {
                if (It->second.SkipHooksBeforeTrap > 0) {
                    It->second.SkipHooksBeforeTrap--;
                    return;
                }
                if (It->second.SingleStep) {
                    It->second.SingleStep = false;
                    DoStepTrap = true;
                }
            }
        }
        if (!DoStepTrap && MaybeBp && gBreakpoints.contains(Addr)) {
            DoBpTrap = true;
        }
    }

    if (DoStepTrap || DoBpTrap) {
        CommandLoop(Uc, Addr, true, 5, /*WillReenterCodeHook=*/false);
    }
}

static void OnGdbMemWatchHook(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void*) {
    (void)Value;
    if (!gActive.load(std::memory_order_relaxed) ||
        !gHasWatchpoints.load(std::memory_order_relaxed) ||
        gInCommandLoop.load(std::memory_order_relaxed)) {
        return;
    }

    const bool IsWrite = (Type == UC_MEM_WRITE);
    const bool IsRead  = (Type == UC_MEM_READ);
    if (!IsWrite && !IsRead)
        return;

    const uint8_t AccessMask = IsWrite ? kWatchWrite : kWatchRead;
    const uint64_t AccessEnd = Addr + (uint64_t)(Size > 0 ? Size : 1);

    WatchStopKind HitKind = WatchStopKind::None;
    uint64_t HitAddr = Addr;
    {
        std::lock_guard<std::mutex> SGuard(gStateMutex);
        for (const auto& Wp : gWatchpoints) {
            if ((Wp.KindMask & AccessMask) == 0)
                continue;
            uint64_t WpEnd = Wp.Addr + (Wp.Size > 0 ? Wp.Size : 1ULL);
            if (Addr < WpEnd && AccessEnd > Wp.Addr) {
                HitAddr = (Addr >= Wp.Addr) ? Addr : Wp.Addr;
                if (Wp.KindMask == (kWatchWrite | kWatchRead)) {
                    HitKind = WatchStopKind::Access;
                } else if (Wp.KindMask == kWatchWrite) {
                    HitKind = WatchStopKind::Write;
                } else {
                    HitKind = WatchStopKind::Read;
                }
                break;
            }
        }
    }

    if (HitKind != WatchStopKind::None) {
        uint64_t CurRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &CurRip);
        CommandLoop(Uc, CurRip, true, 5, /*WillReenterCodeHook=*/false, HitKind, HitAddr);
    }
}

} // namespace internal

using namespace GdbStub::internal;
#pragma comment(lib, "ws2_32.lib")

void AttachEngine(uc_engine* Uc, uint64_t ThreadId) {
    if (!Uc) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    uint64_t Tid = GetOrRegisterEngineTidLocked(Uc, ThreadId);
    if (gActive.load(std::memory_order_acquire) || KevlarGlobal::GdbPort != 0) {
        EnsureHooksOnEngineLocked(gEngines[Uc]);
    }
    (void)Tid;
}

void DetachEngine(uc_engine* Uc) {
    if (!Uc) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It == gEngines.end())
        return;
    if (It->second.CodeHook) {
        uc_hook_del(Uc, It->second.CodeHook);
        It->second.CodeHook = 0;
    }
    if (It->second.MemHook) {
        uc_hook_del(Uc, It->second.MemHook);
        It->second.MemHook = 0;
    }
    gEngines.erase(It);
    gWorldStopCv.notify_all();
}

void EnterGuestExec(uc_engine* Uc) {
    if (!Uc) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It != gEngines.end()) {
        It->second.ActiveInTcg = true;
    }
}

void ExitGuestExec(uc_engine* Uc) {
    if (!Uc) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It != gEngines.end()) {
        It->second.ActiveInTcg = false;
        It->second.Parked = false;
    }
    gWorldStopCv.notify_all();
}

void EnterHostCallback(uc_engine* Uc) {
    if (!Uc) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It != gEngines.end()) {
        It->second.ActiveInTcg = false;
    }
    gWorldStopCv.notify_all();
}

void ExitHostCallback(uc_engine* Uc) {
    if (!Uc) return;
    uint64_t CurRip = 0;
    bool HaveRip = false;
    {
        std::lock_guard<std::mutex> PeekGuard(gStateMutex);
        auto PeekIt = gEngines.find(Uc);
        if (PeekIt == gEngines.end())
            return;
        if (gActive.load(std::memory_order_acquire) &&
            (gWorldStopRequested.load(std::memory_order_acquire) || PeekIt->second.HoldStopped)) {
            if (uc_reg_read(Uc, UC_X86_REG_RIP, &CurRip) == UC_ERR_OK) {
                HaveRip = true;
            }
        }
    }

    std::unique_lock<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Uc);
    if (It == gEngines.end())
        return;
    if (gActive.load(std::memory_order_acquire) &&
        (gWorldStopRequested.load(std::memory_order_acquire) || It->second.HoldStopped)) {
        It->second.Parked = true;
        if (HaveRip && CurRip != 0) {
            It->second.ParkedRip = CurRip;
        }
        gWorldStopCv.notify_all();
        gWorldStopCv.wait(SGuard, [&]() {
            if (!gActive.load(std::memory_order_acquire) || KevlarGlobal::StopRequested)
                return true;
            auto CurIt = gEngines.find(Uc);
            if (CurIt == gEngines.end())
                return true;
            return !gWorldStopRequested.load(std::memory_order_acquire) && !CurIt->second.HoldStopped;
        });
        It = gEngines.find(Uc);
        if (It == gEngines.end())
            return;
        It->second.Parked = false;
        if (It->second.SteppedFromPark) {
            It->second.SteppedFromPark = false;
            It->second.SingleStep = true;
            It->second.SkipHooksBeforeTrap = 0u;
        }
        if (It->second.HasPendingRedirect) {
            uint64_t NewRip = It->second.PendingRedirectRip;
            It->second.HasPendingRedirect = false;
            It->second.SkipHooksBeforeTrap = 1u;
            It->second.ActiveInTcg = true;
            SGuard.unlock();
            uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
            uc_emu_stop(Uc);
            return;
        }
    }
    It->second.ActiveInTcg = true;
}

bool Start(uc_engine* Uc, uint16_t Port, uint64_t InitialRip) {
    if (!Uc || Port == 0) return false;
    if (!gWsaInit) {
        WSADATA Wsa = {};
        if (WSAStartup(MAKEWORD(2, 2), &Wsa) != 0) {
            Logger::Log("{RED}[GDB] WSAStartup failed{RESET}\n");
            return false;
        }
        gWsaInit = true;
    }

    gListenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (gListenSock == INVALID_SOCKET) {
        Logger::Log("{RED}[GDB] socket() failed{RESET}\n");
        return false;
    }

    BOOL Reuse = TRUE;
    setsockopt(gListenSock, SOL_SOCKET, SO_REUSEADDR, (const char*)&Reuse, sizeof(Reuse));

    sockaddr_in Sin = {};
    Sin.sin_family = AF_INET;
    Sin.sin_port = htons(Port);
    inet_pton(AF_INET, "127.0.0.1", &Sin.sin_addr);

    if (bind(gListenSock, (sockaddr*)&Sin, sizeof(Sin)) != 0 || listen(gListenSock, 1) != 0) {
        Logger::Log("{RED}[GDB] bind/listen failed on 127.0.0.1:%u{RESET}\n", (unsigned)Port);
        closesocket(gListenSock);
        gListenSock = INVALID_SOCKET;
        return false;
    }

    Logger::Log("{CYN}[GDB] RSP server listening on 127.0.0.1:%u (waiting for debugger attach at RIP=0x%llx)...{RESET}\n",
        (unsigned)Port, (unsigned long long)InitialRip);
    fflush(stdout);

    {
        ScopedHostPauseTimer AcceptWaitPause;
        gClientSock = accept(gListenSock, nullptr, nullptr);
    }
    if (gClientSock == INVALID_SOCKET) {
        Logger::Log("{RED}[GDB] accept() failed{RESET}\n");
        closesocket(gListenSock);
        gListenSock = INVALID_SOCKET;
        return false;
    }

    BOOL NoDelay = TRUE;
    setsockopt(gClientSock, IPPROTO_TCP, TCP_NODELAY, (const char*)&NoDelay, sizeof(NoDelay));

    gNoAckMode = false;
    gRspReader.Reset();
    {
        std::lock_guard<std::mutex> SGuard(gStateMutex);
        gBreakpoints.clear();
        gWatchpoints.clear();
        gHasWatchpoints.store(false, std::memory_order_release);
        RebuildBloomLocked();
        GetOrRegisterEngineTidLocked(Uc, 1);
        gActive.store(true, std::memory_order_release);
        for (auto& [EUc, St] : gEngines) {
            (void)EUc;
            St.SingleStep = false;
            St.SkipHooksBeforeTrap = 0;
            EnsureHooksOnEngineLocked(St);
        }
    }
    uc_reg_write(Uc, UC_X86_REG_RIP, &InitialRip);
    Logger::Log("{GRN}[GDB] Client connected; halted at DriverEntry 0x%llx{RESET}\n", (unsigned long long)InitialRip);
    CommandLoop(Uc, InitialRip, false, 5, /*WillReenterCodeHook=*/true);
    return true;
}

void Shutdown(uint8_t ExitStatus) {
    if (gActive.load(std::memory_order_acquire) && gClientSock != INVALID_SOCKET) {
        char ExitBuf[8] = {};
        snprintf(ExitBuf, sizeof(ExitBuf), "W%02x", (unsigned)ExitStatus);
        SendPacket(ExitBuf);
    }
    gActive.store(false, std::memory_order_release);
    gWorldStopRequested.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> SGuard(gStateMutex);
        for (auto& [EUc, St] : gEngines) { (void)EUc; St.HoldStopped = false; St.Parked = false; }
    }
    gWorldStopCv.notify_all();
    if (gClientSock != INVALID_SOCKET) { closesocket(gClientSock); gClientSock = INVALID_SOCKET; }
    if (gListenSock != INVALID_SOCKET) { closesocket(gListenSock); gListenSock = INVALID_SOCKET; }
    gRspReader.Reset();
}

void SnapshotEngineRegInfo(uc_engine* Engine, uc_engine* TrapUc, uint64_t& OutRip, uint64_t& OutRsp) {
    OutRip = 0;
    OutRsp = 0;
    if (!Engine) return;
    std::lock_guard<std::mutex> SGuard(gStateMutex);
    auto It = gEngines.find(Engine);
    const bool IsTrap = (Engine == TrapUc);
    const bool IsQuiesced = (It == gEngines.end()) ? false : (It->second.Parked || !It->second.ActiveInTcg);
    if (IsTrap || IsQuiesced) {
        if (It != gEngines.end() && It->second.HasPendingRedirect) {
            OutRip = It->second.PendingRedirectRip;
        } else if (It != gEngines.end() && It->second.Parked && It->second.ParkedRip != 0 && !IsTrap) {
            OutRip = It->second.ParkedRip;
        } else {
            uc_reg_read(Engine, UC_X86_REG_RIP, &OutRip);
        }
        uc_reg_read(Engine, UC_X86_REG_RSP, &OutRsp);
    } else if (It != gEngines.end()) {
        OutRip = It->second.ParkedRip;
    }
}

bool IsActive() { return gActive.load(std::memory_order_acquire); }
bool IsPaused() {
    return gActive.load(std::memory_order_relaxed) &&
           (gInCommandLoop.load(std::memory_order_acquire) || gWorldStopRequested.load(std::memory_order_acquire));
}

bool NotifyTrap(
    uc_engine* Uc,
    uint64_t TrapRip,
    uint8_t SignalNo,
    bool* OutRedirectedRip,
    uint64_t* OutNewRip,
    bool WillReenterAtTrapRip,
    bool* OutRipExplicitlyWritten)
{
    if (OutRedirectedRip) *OutRedirectedRip = false;
    if (OutNewRip) *OutNewRip = TrapRip;
    if (OutRipExplicitlyWritten) *OutRipExplicitlyWritten = false;
    if (!gActive.load(std::memory_order_acquire))
        return false;
    if (!Uc)
        Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return false;
    if (TrapRip == 0)
        uc_reg_read(Uc, UC_X86_REG_RIP, &TrapRip);
    CommandLoop(
        Uc,
        TrapRip,
        /*SendStopSignal=*/true,
        SignalNo ? SignalNo : 5u,
        /*WillReenterCodeHook=*/WillReenterAtTrapRip,
        WatchStopKind::None,
        0,
        OutRedirectedRip,
        OutNewRip,
        OutRipExplicitlyWritten);
    return true;
}

} // namespace GdbStub
