#include "include/unaligned_io.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include <atomic>
#include <cstring>
#include <ctime>
#include <intrin.h>
#include <mutex>

namespace {
std::atomic<uint32_t> gPciConfigAddrLatch{ 0 };
std::atomic<uint8_t> gCmosIndexLatch{ 0 };

struct PitChannelState {
    uint16_t Reload = 0;          // 0 encodes 65536 (binary) or 10000 (BCD)
    uint16_t FrozenCount = 0xFFFFu;
    uint16_t LatchedCount = 0;
    uint64_t AnchorTicks = 0;
    uint8_t AccessMode = 3;       // 1=lobyte, 2=hibyte, 3=lobyte/hibyte
    uint8_t RawMode = 3;          // 3-bit mode field as written to 0x43
    uint8_t OperMode = 3;         // Effective 0..5 mode (6->2, 7->3)
    uint8_t WriteLowStaging = 0;
    uint8_t LatchedStatus = 0;
    bool BcdMode = false;
    bool NullCount = false;
    bool Armed = true;
    bool ReadHighNext = false;
    bool WriteHighNext = false;
    bool CountLatched = false;
    bool LatchReadHighNext = false;
    bool StatusLatched = false;
};

std::mutex gPitMutex;
bool gPitInitialized = false;
PitChannelState gPitChannels[3];
uint8_t gPort61LowBits = 0x01u; // Bit 0 = TIM2GATESPK (enabled after POST), Bit 1 = SPKRDATA

uint64_t GetCurrentPitTicks() {
    int64_t Int100Ns = GetVirtualInterruptTime100Ns();
    if (Int100Ns < 0)
        Int100Ns = 0;
    return (uint64_t)((double)Int100Ns * 0.11931818181818182);
}

uint16_t BinaryToBcd16(uint32_t Val) {
    Val %= 10000u;
    uint32_t D0 = Val % 10u;
    uint32_t D1 = (Val / 10u) % 10u;
    uint32_t D2 = (Val / 100u) % 10u;
    uint32_t D3 = (Val / 1000u) % 10u;
    return (uint16_t)((D3 << 12) | (D2 << 8) | (D1 << 4) | D0);
}

uint32_t BcdToBinary16(uint16_t Bcd) {
    uint32_t D0 = Bcd & 0xFu;
    uint32_t D1 = (Bcd >> 4) & 0xFu;
    uint32_t D2 = (Bcd >> 8) & 0xFu;
    uint32_t D3 = (Bcd >> 12) & 0xFu;
    if (D0 > 9u) D0 = 9u;
    if (D1 > 9u) D1 = 9u;
    if (D2 > 9u) D2 = 9u;
    if (D3 > 9u) D3 = 9u;
    return D3 * 1000u + D2 * 100u + D1 * 10u + D0;
}

uint32_t GetChannelModulus(const PitChannelState& Ch) {
    if (Ch.BcdMode) {
        uint32_t Dec = BcdToBinary16(Ch.Reload);
        return (Dec == 0u) ? 10000u : Dec;
    }
    return (Ch.Reload == 0u) ? 65536u : (uint32_t)Ch.Reload;
}

uint16_t FormatChannelCounterValue(const PitChannelState& Ch, uint32_t RawBinaryVal) {
    if (Ch.BcdMode)
        return BinaryToBcd16(RawBinaryVal);
    return (uint16_t)(RawBinaryVal & 0xFFFFu);
}

void EnsurePitInitializedLocked(uint64_t NowTicks) {
    if (gPitInitialized)
        return;
    gPitInitialized = true;
    gPort61LowBits = 0x01u;
    for (int I = 0; I < 3; ++I) {
        gPitChannels[I] = PitChannelState{};
        gPitChannels[I].AnchorTicks = NowTicks;
        gPitChannels[I].AccessMode = 3u;
        gPitChannels[I].RawMode = (I == 1) ? 2u : 3u;
        gPitChannels[I].OperMode = (I == 1) ? 2u : 3u;
        gPitChannels[I].Reload = (I == 1) ? 18u : 0u;
        gPitChannels[I].Armed = true;
        gPitChannels[I].FrozenCount = FormatChannelCounterValue(gPitChannels[I], GetChannelModulus(gPitChannels[I]));
    }
}

void EvaluatePitChannelLocked(int ChIdx, uint64_t NowTicks, uint16_t& OutCount, bool& OutPinHigh) {
    const PitChannelState& Ch = gPitChannels[ChIdx];
    const bool GateHigh = (ChIdx != 2) || ((gPort61LowBits & 0x01u) != 0u);
    const uint32_t Mod = GetChannelModulus(Ch);

    if (!Ch.Armed) {
        OutCount = FormatChannelCounterValue(Ch, Mod);
        OutPinHigh = (Ch.OperMode != 0u);
        return;
    }

    if (!GateHigh) {
        OutCount = Ch.FrozenCount;
        OutPinHigh = (Ch.OperMode == 2u || Ch.OperMode == 3u)
            ? true
            : (Ch.OperMode == 0u ? false : true);
        return;
    }

    const uint64_t Elapsed = (NowTicks >= Ch.AnchorTicks) ? (NowTicks - Ch.AnchorTicks) : 0ULL;

    switch (Ch.OperMode) {
    case 0u: // Interrupt on Terminal Count
    case 1u: // Hardware Retriggerable One-Shot
        if (Elapsed < Mod) {
            OutCount = FormatChannelCounterValue(Ch, (uint32_t)(Mod - Elapsed));
            OutPinHigh = false;
        } else {
            const uint64_t PostWrap = (Elapsed - Mod) & (Ch.BcdMode ? 0ULL : 0xFFFFULL);
            const uint32_t Wrapped = Ch.BcdMode
                ? (uint32_t)((10000ULL - ((Elapsed - Mod) % 10000ULL)) % 10000ULL)
                : (uint32_t)((0x10000ULL - (PostWrap & 0xFFFFULL)) & 0xFFFFULL);
            OutCount = FormatChannelCounterValue(Ch, Wrapped);
            OutPinHigh = true;
        }
        break;

    case 2u: { // Rate Generator
        const uint32_t EffMod = (Mod > 1u) ? Mod : 1u;
        const uint32_t Phase = (uint32_t)(Elapsed % EffMod);
        const uint32_t Cur = EffMod - Phase;
        OutCount = FormatChannelCounterValue(Ch, Cur);
        OutPinHigh = (Cur != 1u);
        break;
    }

    case 3u: { // Square Wave Generator
        const uint32_t EffMod = (Mod > 1u) ? Mod : 2u;
        const uint32_t Phase = (uint32_t)(Elapsed % EffMod);
        const uint32_t Half = EffMod / 2u;
        OutPinHigh = (Phase < Half);
        const uint32_t SubPhase = OutPinHigh ? Phase : (Phase - Half);
        const uint32_t BaseEven = EffMod & ~1u;
        const uint32_t Step = (SubPhase * 2u) % (BaseEven ? BaseEven : 2u);
        const uint32_t Cur = (BaseEven >= Step) ? (BaseEven - Step) : 0u;
        OutCount = FormatChannelCounterValue(Ch, Cur == 0u ? EffMod : Cur);
        break;
    }

    case 4u: // Software Triggered Strobe
    case 5u: // Hardware Triggered Strobe
    default:
        if (Elapsed < Mod) {
            OutCount = FormatChannelCounterValue(Ch, (uint32_t)(Mod - Elapsed));
            OutPinHigh = true;
        } else if (Elapsed == Mod) {
            OutCount = 0;
            OutPinHigh = false;
        } else {
            const uint32_t Wrapped = Ch.BcdMode
                ? (uint32_t)((10000ULL - ((Elapsed - Mod) % 10000ULL)) % 10000ULL)
                : (uint32_t)((0x10000ULL - ((Elapsed - Mod) & 0xFFFFULL)) & 0xFFFFULL);
            OutCount = FormatChannelCounterValue(Ch, Wrapped);
            OutPinHigh = true;
        }
        break;
    }
}

void LatchChannelCountLocked(int ChIdx, uint64_t NowTicks) {
    PitChannelState& Ch = gPitChannels[ChIdx];
    if (Ch.CountLatched)
        return; // 8254 spec: subsequent latch commands while latched are ignored
    uint16_t CurCount = 0;
    bool DummyOut = false;
    EvaluatePitChannelLocked(ChIdx, NowTicks, CurCount, DummyOut);
    Ch.LatchedCount = CurCount;
    Ch.CountLatched = true;
    Ch.LatchReadHighNext = false;
}

void LatchChannelStatusLocked(int ChIdx, uint64_t NowTicks) {
    PitChannelState& Ch = gPitChannels[ChIdx];
    if (Ch.StatusLatched)
        return;
    uint16_t DummyCount = 0;
    bool OutHigh = false;
    EvaluatePitChannelLocked(ChIdx, NowTicks, DummyCount, OutHigh);
    Ch.LatchedStatus =
        (uint8_t)((OutHigh ? 0x80u : 0x00u) |
                  (Ch.NullCount ? 0x40u : 0x00u) |
                  ((Ch.AccessMode & 0x03u) << 4) |
                  ((Ch.RawMode & 0x07u) << 1) |
                  (Ch.BcdMode ? 0x01u : 0x00u));
    Ch.StatusLatched = true;
}

uint8_t ReadPitChannelByteLocked(int ChIdx, uint64_t NowTicks) {
    PitChannelState& Ch = gPitChannels[ChIdx];
    if (Ch.StatusLatched) {
        Ch.StatusLatched = false;
        return Ch.LatchedStatus;
    }

    if (Ch.CountLatched) {
        uint8_t Out = 0;
        if (Ch.AccessMode == 1u) {
            Out = (uint8_t)(Ch.LatchedCount & 0xFFu);
            Ch.CountLatched = false;
        } else if (Ch.AccessMode == 2u) {
            Out = (uint8_t)((Ch.LatchedCount >> 8) & 0xFFu);
            Ch.CountLatched = false;
        } else {
            if (!Ch.LatchReadHighNext) {
                Out = (uint8_t)(Ch.LatchedCount & 0xFFu);
                Ch.LatchReadHighNext = true;
            } else {
                Out = (uint8_t)((Ch.LatchedCount >> 8) & 0xFFu);
                Ch.LatchReadHighNext = false;
                Ch.CountLatched = false;
            }
        }
        return Out;
    }

    uint16_t LiveCount = 0;
    bool DummyOut = false;
    EvaluatePitChannelLocked(ChIdx, NowTicks, LiveCount, DummyOut);
    if (Ch.AccessMode == 1u)
        return (uint8_t)(LiveCount & 0xFFu);
    if (Ch.AccessMode == 2u)
        return (uint8_t)((LiveCount >> 8) & 0xFFu);

    uint8_t Out = Ch.ReadHighNext
        ? (uint8_t)((LiveCount >> 8) & 0xFFu)
        : (uint8_t)(LiveCount & 0xFFu);
    Ch.ReadHighNext = !Ch.ReadHighNext;
    return Out;
}

void WritePitChannelByteLocked(int ChIdx, uint8_t Val, uint64_t NowTicks) {
    PitChannelState& Ch = gPitChannels[ChIdx];
    auto CommitReload = [&](uint16_t NewReload) {
        Ch.Reload = NewReload;
        Ch.NullCount = false;
        Ch.Armed = true;
        Ch.AnchorTicks = NowTicks;
        Ch.FrozenCount = FormatChannelCounterValue(Ch, GetChannelModulus(Ch));
    };

    if (Ch.AccessMode == 1u) {
        CommitReload((uint16_t)Val);
    } else if (Ch.AccessMode == 2u) {
        CommitReload((uint16_t)((uint16_t)Val << 8));
    } else {
        if (!Ch.WriteHighNext) {
            Ch.WriteLowStaging = Val;
            Ch.WriteHighNext = true;
            if (Ch.OperMode == 0u) {
                Ch.Armed = false; // Mode 0 stops counting after LSB write until MSB is loaded
            }
        } else {
            Ch.WriteHighNext = false;
            CommitReload((uint16_t)(((uint16_t)Val << 8) | Ch.WriteLowStaging));
        }
    }
}

void WritePitCommandLocked(uint8_t Cmd, uint64_t NowTicks) {
    const uint8_t Sc = (Cmd >> 6) & 0x03u;
    if (Sc == 3u) {
        // 8254 Read-Back Command: [1, 1, !COUNT, !STATUS, CNT2, CNT1, CNT0, 0]
        const bool DoLatchCount = (Cmd & 0x20u) == 0u;
        const bool DoLatchStatus = (Cmd & 0x10u) == 0u;
        for (int C = 0; C < 3; ++C) {
            if ((Cmd & (uint8_t)(2u << C)) != 0u) {
                if (DoLatchStatus)
                    LatchChannelStatusLocked(C, NowTicks);
                if (DoLatchCount)
                    LatchChannelCountLocked(C, NowTicks);
            }
        }
        return;
    }

    const uint8_t Rw = (Cmd >> 4) & 0x03u;
    if (Rw == 0u) {
        LatchChannelCountLocked((int)Sc, NowTicks);
        return;
    }

    PitChannelState& Ch = gPitChannels[Sc];
    const uint8_t RawMode = (Cmd >> 1) & 0x07u;
    Ch.AccessMode = Rw;
    Ch.RawMode = RawMode;
    Ch.OperMode = (RawMode >= 6u) ? (uint8_t)(RawMode - 4u) : RawMode;
    Ch.BcdMode = (Cmd & 0x01u) != 0u;
    Ch.NullCount = true;
    Ch.ReadHighNext = false;
    Ch.WriteHighNext = false;
    Ch.CountLatched = false;
    Ch.LatchReadHighNext = false;
    Ch.StatusLatched = false;
    if (Ch.OperMode == 0u) {
        Ch.Armed = false;
    }
}

uint8_t ToBcd8(int V) {
    if (V < 0) V = 0;
    V %= 100;
    return (uint8_t)(((V / 10) << 4) | (V % 10));
}

bool PopulateSyntheticPciHeader(uint32_t Bus, uint32_t Dev, uint32_t Func, uint8_t (&Cfg)[256]) {
    memset(Cfg, 0xFF, sizeof(Cfg));
    if (Bus > 1) return false;

    const auto& Prof = KevlarTelemetry::GetProfileRef();
    bool IsAmd = false;
    if (Prof.Loaded && Prof.CpuVendor == "AuthenticAMD") {
        IsAmd = true;
    } else if (!Prof.Loaded && !UnicornEmu::IntelCpuSpoofEnabled) {
        int Cpu0[4] = {};
        __cpuid(Cpu0, 0);
        if (Cpu0[1] == 0x68747541) IsAmd = true; // "Auth"
    }

    auto InitStdHeader = [&](uint16_t Vid, uint16_t Did, uint8_t Rev, uint8_t ProgIf, uint8_t SubCls, uint8_t BaseCls, uint8_t HdrType, uint16_t SubVid, uint16_t SubDid) {
        memset(Cfg, 0, sizeof(Cfg));
        WriteLe<uint16_t>(Cfg + 0x00, static_cast<uint16_t>(Vid));
        WriteLe<uint16_t>(Cfg + 0x02, static_cast<uint16_t>(Did));
        WriteLe<uint16_t>(Cfg + 0x04, static_cast<uint16_t>(0x0006u));
        WriteLe<uint16_t>(Cfg + 0x06, static_cast<uint16_t>(0x0010u));
        Cfg[0x08] = Rev;
        Cfg[0x09] = ProgIf;
        Cfg[0x0A] = SubCls;
        Cfg[0x0B] = BaseCls;
        Cfg[0x0E] = HdrType;
        if ((HdrType & 0x7Fu) == 0x00u) {
            WriteLe<uint16_t>(Cfg + 0x2C, static_cast<uint16_t>(SubVid));
            WriteLe<uint16_t>(Cfg + 0x2E, static_cast<uint16_t>(SubDid));
        }
    };

    const uint16_t SubVid = IsAmd ? 0x1462u : 0x1043u;
    const uint16_t SubDid = IsAmd ? 0x7D75u : 0x8882u;

    if (Bus == 1) {
        if (Dev == 0 && Func == 0) {
            InitStdHeader(0x144Du, 0xA80Au, 0x00u, 0x02u, 0x08u, 0x01u, 0x00u, 0x144Du, 0xA801u);
            WriteLe<uint32_t>(Cfg + 0x10, static_cast<uint32_t>(0xF7100004u));
            Cfg[0x34] = 0x40u;
            Cfg[0x3C] = 0x10u; Cfg[0x3D] = 0x01u;
            return true;
        }
        return false;
    }

    if (Dev == 0 && Func == 0) {
        InitStdHeader(IsAmd ? 0x1022u : 0x8086u, IsAmd ? 0x14D8u : 0xA700u, 0x01u, 0x00u, 0x00u, 0x06u, 0x80u, SubVid, SubDid);
        return true;
    }
    if (Dev == 1 && Func == 0) {
        InitStdHeader(IsAmd ? 0x1022u : 0x8086u, IsAmd ? 0x14DAu : 0xA70Du, 0x01u, 0x00u, 0x04u, 0x06u, 0x01u, SubVid, SubDid);
        Cfg[0x18] = 0x00;
        Cfg[0x19] = 0x01;
        Cfg[0x1A] = 0x01;
        return true;
    }
    if (Dev == 2 && Func == 0) {
        InitStdHeader(IsAmd ? 0x1002u : 0x8086u, IsAmd ? 0x164Eu : 0xA780u, 0x04u, 0x00u, 0x00u, 0x03u, 0x00u, SubVid, SubDid);
        WriteLe<uint32_t>(Cfg + 0x10, static_cast<uint32_t>(0xE0000004u));
        WriteLe<uint32_t>(Cfg + 0x18, static_cast<uint32_t>(0xC000000Cu));
        return true;
    }
    if (Dev == 4 && Func == 0) {
        InitStdHeader(0x144Du, 0xA80Au, 0x00u, 0x02u, 0x08u, 0x01u, 0x00u, 0x144Du, 0xA801u);
        WriteLe<uint32_t>(Cfg + 0x10, static_cast<uint32_t>(0xF7000004u));
        Cfg[0x3C] = 0x11u; Cfg[0x3D] = 0x01u;
        return true;
    }
    if (Dev == 0x14 && Func == 0) {
        InitStdHeader(IsAmd ? 0x1022u : 0x8086u, IsAmd ? 0x790Bu : 0x7A23u, 0x11u, 0x00u, 0x05u, 0x0Cu, 0x80u, SubVid, SubDid);
        return true;
    }
    if (Dev == 0x1F && Func == 0) {
        InitStdHeader(IsAmd ? 0x1022u : 0x8086u, IsAmd ? 0x790Eu : 0x7A04u, 0x11u, 0x00u, 0x01u, 0x06u, 0x80u, SubVid, SubDid);
        return true;
    }
    return false;
}

uint32_t MaskToIoSize(uint32_t Val, int Size) {
    if (Size == 1) return Val & 0xFFu;
    if (Size == 2) return Val & 0xFFFFu;
    return Val;
}

uint32_t DispatchPortIn(uint32_t Port, int Size) {
    if (Port == 0xCF8) {
        uint32_t Val = MaskToIoSize(gPciConfigAddrLatch.load(std::memory_order_relaxed), Size);
        Logger::Log("{GRY}IN PCI CONFIG_ADDR port=0x%x size=%d -> 0x%x{RESET}\n", Port, Size, Val);
        return Val;
    }
    if (Port >= 0xCFC && Port <= 0xCFF) {
        uint32_t Latch = gPciConfigAddrLatch.load(std::memory_order_relaxed);
        uint32_t Val = 0xFFFFFFFFu;
        if (Latch & 0x80000000u) {
            uint32_t Bus = (Latch >> 16) & 0xFFu;
            uint32_t Dev = (Latch >> 11) & 0x1Fu;
            uint32_t Func = (Latch >> 8) & 0x07u;
            uint32_t Reg = (Latch & 0xFCu) + (Port - 0xCFCu);
            uint8_t Cfg[256];
            if (PopulateSyntheticPciHeader(Bus, Dev, Func, Cfg) && Reg + (uint32_t)Size <= 256u) {
                Val = 0;
                memcpy(&Val, Cfg + Reg, (size_t)Size);
            }
        }
        Val = MaskToIoSize(Val, Size);
        Logger::Log("{GRY}IN PCI CONFIG_DATA port=0x%x size=%d latch=0x%08x -> 0x%x{RESET}\n", Port, Size, Latch, Val);
        return Val;
    }
    if (Port == 0x408 || Port == 0xB008 || Port == 0x808) {
        uint64_t Ticks = (uint64_t)((double)GetVirtualInterruptTime100Ns() * 0.3579545);
        uint32_t Val = MaskToIoSize((uint32_t)(Ticks & 0x00FFFFFFULL), Size);
        Logger::Log("{GRY}IN ACPI_PM_TMR port=0x%x size=%d -> 0x%x{RESET}\n", Port, Size, Val);
        return Val;
    }
    if (Port >= 0x40 && Port <= 0x42) {
        const uint64_t NowTicks = GetCurrentPitTicks();
        std::lock_guard<std::mutex> Guard(gPitMutex);
        EnsurePitInitializedLocked(NowTicks);
        uint32_t OutVal = ReadPitChannelByteLocked((int)(Port - 0x40u), NowTicks);
        if (Size >= 2) {
            const uint32_t HiPort = Port + 1u;
            uint32_t HiByte = (HiPort <= 0x42u)
                ? ReadPitChannelByteLocked((int)(HiPort - 0x40u), NowTicks)
                : 0xFFu;
            OutVal |= (HiByte << 8);
        }
        if (Size == 4) {
            OutVal |= 0xFFFF0000u;
        }
        return MaskToIoSize(OutVal, Size);
    }
    if (Port == 0x61) {
        const uint64_t Int100Ns = (uint64_t)(GetVirtualInterruptTime100Ns() > 0 ? GetVirtualInterruptTime100Ns() : 0);
        const uint64_t NowTicks = (uint64_t)((double)Int100Ns * 0.11931818181818182);
        const uint32_t RefreshBit = ((Int100Ns / 150ULL) & 1ULL) ? 0x10u : 0x00u;
        std::lock_guard<std::mutex> Guard(gPitMutex);
        EnsurePitInitializedLocked(NowTicks);
        uint16_t DummyCount = 0;
        bool Ch2OutHigh = false;
        EvaluatePitChannelLocked(2, NowTicks, DummyCount, Ch2OutHigh);
        const uint32_t Val =
            (uint32_t)(gPort61LowBits & 0x0Fu) |
            RefreshBit |
            (Ch2OutHigh ? 0x20u : 0x00u);
        return MaskToIoSize(Val, Size);
    }
    if (Port == 0x71) {
        uint8_t Idx = gCmosIndexLatch.load(std::memory_order_relaxed) & 0x7Fu;
        int64_t Sys100Ns = GetVirtualSystemTime100Ns();
        constexpr int64_t kEpochDiff100Ns = 116444736000000000LL;
        time_t UnixSec = (Sys100Ns > kEpochDiff100Ns) ? (time_t)((Sys100Ns - kEpochDiff100Ns) / 10000000LL) : 1700000000;
        tm UtcTm{};
        gmtime_s(&UtcTm, &UnixSec);
        uint8_t RtcVal = 0;
        switch (Idx) {
        case 0x00: RtcVal = ToBcd8(UtcTm.tm_sec); break;
        case 0x02: RtcVal = ToBcd8(UtcTm.tm_min); break;
        case 0x04: RtcVal = ToBcd8(UtcTm.tm_hour); break;
        case 0x06: RtcVal = ToBcd8(UtcTm.tm_wday + 1); break;
        case 0x07: RtcVal = ToBcd8(UtcTm.tm_mday); break;
        case 0x08: RtcVal = ToBcd8(UtcTm.tm_mon + 1); break;
        case 0x09: RtcVal = ToBcd8((UtcTm.tm_year + 1900) % 100); break;
        case 0x0A: RtcVal = 0x26; break;
        case 0x0B: RtcVal = 0x02; break;
        case 0x0C: RtcVal = 0x00; break;
        case 0x0D: RtcVal = 0x80; break;
        case 0x32: RtcVal = ToBcd8((UtcTm.tm_year + 1900) / 100); break;
        default: RtcVal = 0x00; break;
        }
        return MaskToIoSize(RtcVal, Size);
    }
    uint32_t FloatingVal = MaskToIoSize(0xFFFFFFFFu, Size);
    Logger::Log("{GRY}IN port=0x%x size=%d -> 0x%x (floating bus){RESET}\n", Port, Size, FloatingVal);
    return FloatingVal;
}
} // namespace

void UnicornEmu::ResetPortIoState() {
    gPciConfigAddrLatch.store(0, std::memory_order_relaxed);
    gCmosIndexLatch.store(0, std::memory_order_relaxed);
    std::lock_guard<std::mutex> Guard(gPitMutex);
    gPitInitialized = false;
    gPort61LowBits = 0x01u;
}

uint32_t UnicornEmu::ReadSyntheticPciConfigBytes(uint32_t Bus, uint32_t Dev, uint32_t Func, uint32_t Offset, void* OutBuf, uint32_t Length) {
    if (!OutBuf || Length == 0 || Offset >= 256) return 0;
    uint8_t Cfg[256];
    bool Present = PopulateSyntheticPciHeader(Bus, Dev, Func, Cfg);
    if (!Present) {
        memset(OutBuf, 0xFF, Length);
        return (Offset == 0 && Length >= 2) ? 2u : 0u;
    }
    uint32_t Avail = 256u - Offset;
    uint32_t CopyLen = (Length < Avail) ? Length : Avail;
    memcpy(OutBuf, Cfg + Offset, CopyLen);
    if (CopyLen < Length) {
        memset((uint8_t*)OutBuf + CopyLen, 0xFF, Length - CopyLen);
    }
    return CopyLen;
}

uint32_t UnicornEmu::Hooks::OnIn(uc_engine* Uc, uint32_t Port, int Size, void* UserData) {
    (void)Uc; (void)UserData;
    return DispatchPortIn(Port, Size);
}

void UnicornEmu::Hooks::OnOut(uc_engine* Uc, uint32_t Port, int Size, uint32_t Value, void* UserData) {
    (void)Uc; (void)UserData;
    if (Port == 0xCF8 && Size == 4) {
        gPciConfigAddrLatch.store(Value, std::memory_order_relaxed);
    } else if (Port == 0x70) {
        gCmosIndexLatch.store((uint8_t)(Value & 0xFFu), std::memory_order_relaxed);
    } else if (Port >= 0x40 && Port <= 0x43) {
        const uint64_t NowTicks = GetCurrentPitTicks();
        std::lock_guard<std::mutex> Guard(gPitMutex);
        EnsurePitInitializedLocked(NowTicks);
        if (Port == 0x43) {
            WritePitCommandLocked((uint8_t)(Value & 0xFFu), NowTicks);
        } else {
            WritePitChannelByteLocked((int)(Port - 0x40u), (uint8_t)(Value & 0xFFu), NowTicks);
            if (Size >= 2 && (Port + 1u) <= 0x43u) {
                const uint8_t HiVal = (uint8_t)((Value >> 8) & 0xFFu);
                if (Port + 1u == 0x43u) WritePitCommandLocked(HiVal, NowTicks);
                else WritePitChannelByteLocked((int)(Port + 1u - 0x40u), HiVal, NowTicks);
            }
        }
    } else if (Port == 0x61) {
        const uint64_t NowTicks = GetCurrentPitTicks();
        std::lock_guard<std::mutex> Guard(gPitMutex);
        EnsurePitInitializedLocked(NowTicks);
        const bool OldGate = (gPort61LowBits & 0x01u) != 0u;
        const bool NewGate = (Value & 0x01u) != 0u;
        if (OldGate && !NewGate) {
            uint16_t CurCount = 0;
            bool DummyOut = false;
            EvaluatePitChannelLocked(2, NowTicks, CurCount, DummyOut);
            gPitChannels[2].FrozenCount = CurCount;
        }
        gPort61LowBits = (uint8_t)(Value & 0x0Fu);
        if (!OldGate && NewGate) {
            PitChannelState& Ch2 = gPitChannels[2];
            if (Ch2.OperMode == 0u || Ch2.OperMode == 4u) {
                // 8254 Mode 0 / Mode 4 Gate is level-sensitive: resume from FrozenCount rather than reloading Mod.
                const uint32_t Mod = GetChannelModulus(Ch2);
                const uint32_t FullSpan = Ch2.BcdMode ? 10000u : 65536u;
                uint32_t Rem = Ch2.BcdMode ? BcdToBinary16(Ch2.FrozenCount) : (uint32_t)Ch2.FrozenCount;
                if (Rem == 0u && Mod == FullSpan) {
                    Rem = FullSpan;
                }
                const uint64_t ElapsedSoFar = (Rem <= Mod)
                    ? (uint64_t)(Mod - Rem)
                    : ((uint64_t)Mod + (uint64_t)(FullSpan - Rem));
                Ch2.AnchorTicks = (NowTicks >= ElapsedSoFar) ? (NowTicks - ElapsedSoFar) : 0ULL;
            } else {
                // Modes 1, 2, 3, 5 reload/retrigger from initial reload value on Gate rising edge.
                Ch2.AnchorTicks = NowTicks;
            }
        }
    }
    Logger::Log("{GRY}OUT port=0x%x size=%d val=0x%x{RESET}\n", Port, Size, Value);
}
