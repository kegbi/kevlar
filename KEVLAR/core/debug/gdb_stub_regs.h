#pragma once
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace GdbStub::detail {

constexpr uint8_t kWatchWrite = 0x01;
constexpr uint8_t kWatchRead  = 0x02;

struct WatchpointEntry {
    uint64_t Addr = 0;
    uint64_t Size = 1;
    uint8_t KindMask = 0;
};

struct AttachedEngineState {
    uc_engine* Uc = nullptr;
    uint64_t GdbTid = 1;
    uc_hook CodeHook = 0;
    uc_hook MemHook = 0;
    bool SingleStep = false;
    bool SteppedFromPark = false;
    uint32_t SkipHooksBeforeTrap = 0;
    bool ActiveInTcg = false;
    bool Parked = false;
    bool HoldStopped = false;
    uint64_t ParkedRip = 0;
    bool HasPendingRedirect = false;
    uint64_t PendingRedirectRip = 0;
};

enum class WatchStopKind {
    None = 0,
    Write,
    Read,
    Access
};

constexpr int kTotalGdbRegs = 43;

constexpr const char* kTargetXml =
    "<?xml version=\"1.0\"?>"
    "<!DOCTYPE target SYSTEM \"gdb-target.dtd\">"
    "<target version=\"1.0\">"
    "<architecture>i386:x86-64</architecture>"
    "<feature name=\"org.gnu.gdb.i386.core\">"
    "<reg name=\"rax\" bitsize=\"64\" type=\"int64\" regnum=\"0\"/>"
    "<reg name=\"rbx\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rcx\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rdx\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rsi\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rdi\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rbp\" bitsize=\"64\" type=\"data_ptr\"/>"
    "<reg name=\"rsp\" bitsize=\"64\" type=\"data_ptr\"/>"
    "<reg name=\"r8\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r9\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r10\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r11\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r12\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r13\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r14\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"r15\" bitsize=\"64\" type=\"int64\"/>"
    "<reg name=\"rip\" bitsize=\"64\" type=\"code_ptr\"/>"
    "<reg name=\"eflags\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"cs\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"ss\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"ds\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"es\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"fs\" bitsize=\"32\" type=\"int32\"/>"
    "<reg name=\"gs\" bitsize=\"32\" type=\"int32\"/>"
    "</feature>"
    "<feature name=\"org.gnu.gdb.i386.sse\">"
    "<reg name=\"xmm0\" bitsize=\"128\" type=\"uint128\" regnum=\"24\"/>"
    "<reg name=\"xmm1\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm2\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm3\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm4\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm5\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm6\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm7\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm8\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm9\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm10\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm11\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm12\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm13\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm14\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"xmm15\" bitsize=\"128\" type=\"uint128\"/>"
    "<reg name=\"mxcsr\" bitsize=\"32\" type=\"int32\" regnum=\"40\"/>"
    "</feature>"
    "<feature name=\"org.gnu.gdb.i386.segments\">"
    "<reg name=\"fs_base\" bitsize=\"64\" type=\"int\" regnum=\"41\"/>"
    "<reg name=\"gs_base\" bitsize=\"64\" type=\"int\" regnum=\"42\"/>"
    "</feature>"
    "</target>";

inline constexpr int kCoreGdbRegOrder[24] = {
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RIP, UC_X86_REG_EFLAGS,
    UC_X86_REG_CS,  UC_X86_REG_SS,  UC_X86_REG_DS,  UC_X86_REG_ES,
    UC_X86_REG_FS,  UC_X86_REG_GS
};


inline int RegWidthBytes(int Idx) {
    if (Idx < 17) return 8;
    if (Idx < 24) return 4;
    if (Idx < 40) return 16; // xmm0..xmm15
    if (Idx == 40) return 4; // mxcsr
    return 8;                // fs_base, gs_base
}


inline void AppendHexBytes(std::string& Out, const uint8_t* Data, int Bytes) {
    static const char kHex[] = "0123456789abcdef";
    for (int I = 0; I < Bytes; ++I) {
        uint8_t B = Data[I];
        Out.push_back(kHex[B >> 4]);
        Out.push_back(kHex[B & 0xFu]);
    }
}

inline void AppendHexLe(std::string& Out, uint64_t Val, int Bytes) {
    uint8_t Raw[8] = {};
    for (int I = 0; I < Bytes && I < 8; ++I) {
        Raw[I] = (uint8_t)((Val >> (I * 8)) & 0xFFu);
    }
    AppendHexBytes(Out, Raw, Bytes);
}

inline int HexNibble(char C) {
    if (C >= '0' && C <= '9') return C - '0';
    if (C >= 'a' && C <= 'f') return C - 'a' + 10;
    if (C >= 'A' && C <= 'F') return C - 'A' + 10;
    return -1;
}

inline bool ParseHexBytes(const char* Hex, int Bytes, uint8_t* OutBuf) {
    for (int I = 0; I < Bytes; ++I) {
        int Hi = HexNibble(Hex[I * 2]);
        int Lo = HexNibble(Hex[I * 2 + 1]);
        if (Hi < 0 || Lo < 0) return false;
        OutBuf[I] = (uint8_t)((Hi << 4) | Lo);
    }
    return true;
}

inline bool ParseHexLe(const char* Hex, int Bytes, uint64_t& OutVal) {
    uint8_t Raw[8] = {};
    if (Bytes > 8 || !ParseHexBytes(Hex, Bytes, Raw))
        return false;
    OutVal = 0;
    for (int I = 0; I < Bytes; ++I) {
        OutVal |= ((uint64_t)Raw[I]) << (I * 8);
    }
    return true;
}


inline void AppendRegHex(
    std::string& Out,
    uc_engine* TargetUc,
    int Idx,
    uc_engine* TrapUc,
    uint64_t TrapRip,
    bool HasTargetRipOverride = false,
    uint64_t TargetRipOverride = 0)
{
    if (Idx < 16) {
        uint64_t Val = 0;
        uc_reg_read(TargetUc, kCoreGdbRegOrder[Idx], &Val);
        AppendHexLe(Out, Val, 8);
    } else if (Idx == 16) {
        uint64_t Val = TrapRip;
        if (TargetUc != TrapUc) {
            if (HasTargetRipOverride) {
                Val = TargetRipOverride;
            } else {
                uc_reg_read(TargetUc, UC_X86_REG_RIP, &Val);
            }
        }
        AppendHexLe(Out, Val, 8);
    } else if (Idx == 17) {
        uint64_t Rfl = 0;
        uc_reg_read(TargetUc, UC_X86_REG_RFLAGS, &Rfl);
        AppendHexLe(Out, (uint32_t)Rfl, 4);
    } else if (Idx < 24) {
        uint16_t Seg = 0;
        uc_reg_read(TargetUc, kCoreGdbRegOrder[Idx], &Seg);
        AppendHexLe(Out, Seg, 4);
    } else if (Idx < 40) {
        uint8_t Xmm[16] = {};
        uc_reg_read(TargetUc, UC_X86_REG_XMM0 + (Idx - 24), Xmm);
        AppendHexBytes(Out, Xmm, 16);
    } else if (Idx == 40) {
        uint32_t Mxcsr = 0x1F80u;
        uc_reg_read(TargetUc, UC_X86_REG_MXCSR, &Mxcsr);
        AppendHexLe(Out, Mxcsr, 4);
    } else if (Idx == 41) {
        uint64_t FsBase = 0;
        uc_reg_read(TargetUc, UC_X86_REG_FS_BASE, &FsBase);
        AppendHexLe(Out, FsBase, 8);
    } else if (Idx == 42) {
        uint64_t GsBase = 0;
        uc_reg_read(TargetUc, UC_X86_REG_GS_BASE, &GsBase);
        AppendHexLe(Out, GsBase, 8);
    }
}

inline bool WriteRegFromHex(
    uc_engine* TargetUc,
    int Idx,
    const char* Hex,
    uc_engine* TrapUc,
    bool& RipChangedOnTrapUc,
    uint64_t& NewTrapRip,
    bool* OutPeerRipChanged = nullptr,
    uint64_t* OutPeerNewRip = nullptr)
{
    int W = RegWidthBytes(Idx);
    if (Idx < 17) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 8, Val)) return false;
        if (Idx == 16) {
            if (TargetUc == TrapUc) {
                RipChangedOnTrapUc = true;
                NewTrapRip = Val;
            } else if (OutPeerRipChanged && OutPeerNewRip) {
                *OutPeerRipChanged = true;
                *OutPeerNewRip = Val;
            } else {
                uc_reg_write(TargetUc, UC_X86_REG_RIP, &Val);
            }
            return true;
        }
        uc_reg_write(TargetUc, kCoreGdbRegOrder[Idx], &Val);
        return true;
    }
    if (Idx == 17) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 4, Val)) return false;
        uint64_t Rfl = Val & 0xFFFFFFFFULL;
        uc_reg_write(TargetUc, UC_X86_REG_RFLAGS, &Rfl);
        return true;
    }
    if (Idx < 24) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 4, Val)) return false;
        uint16_t Seg = (uint16_t)Val;
        uc_reg_write(TargetUc, kCoreGdbRegOrder[Idx], &Seg);
        return true;
    }
    if (Idx < 40) {
        uint8_t Xmm[16] = {};
        if (!ParseHexBytes(Hex, 16, Xmm)) return false;
        uc_reg_write(TargetUc, UC_X86_REG_XMM0 + (Idx - 24), Xmm);
        return true;
    }
    if (Idx == 40) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 4, Val)) return false;
        uint32_t Mxcsr = (uint32_t)Val;
        uc_reg_write(TargetUc, UC_X86_REG_MXCSR, &Mxcsr);
        return true;
    }
    if (Idx == 41) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 8, Val)) return false;
        uc_reg_write(TargetUc, UC_X86_REG_FS_BASE, &Val);
        UnicornEmu::SetEngineMsrValue(TargetUc, 0xC0000100u, Val);
        return true;
    }
    if (Idx == 42) {
        uint64_t Val = 0;
        if (!ParseHexLe(Hex, 8, Val)) return false;
        uc_reg_write(TargetUc, UC_X86_REG_GS_BASE, &Val);
        UnicornEmu::SetEngineMsrValue(TargetUc, 0xC0000101u, Val);
        return true;
    }
    (void)W;
    return false;
}

enum class VContActionKind {
    Hold = 0,
    Continue,
    Step
};

struct VContClause {
    VContActionKind Kind = VContActionKind::Continue;
    long long Tid = -1; // -1 = all remaining threads; >0 = specific GDB tid
};

inline bool ParseVContPacket(const std::string& Pkt, std::vector<VContClause>& OutClauses) {
    OutClauses.clear();
    if (Pkt.rfind("vCont;", 0) != 0)
        return false;
    size_t Pos = 6;
    while (Pos < Pkt.size()) {
        size_t Semi = Pkt.find(';', Pos);
        std::string Item = (Semi == std::string::npos) ? Pkt.substr(Pos) : Pkt.substr(Pos, Semi - Pos);
        Pos = (Semi == std::string::npos) ? Pkt.size() : (Semi + 1);
        if (Item.empty())
            continue;
        VContClause Clause{};
        char Act = Item[0];
        if (Act == 's' || Act == 'S') {
            Clause.Kind = VContActionKind::Step;
        } else if (Act == 'c' || Act == 'C') {
            Clause.Kind = VContActionKind::Continue;
        } else {
            continue;
        }
        size_t Colon = Item.find(':');
        if (Colon != std::string::npos && Colon + 1 < Item.size()) {
            const char* TidStr = Item.c_str() + Colon + 1;
            // Handle optional multiprocess p<pid>.<tid> prefix
            const char* Dot = strchr(TidStr, '.');
            if (Dot) TidStr = Dot + 1;
            Clause.Tid = strtoll(TidStr, nullptr, 16);
        } else {
            Clause.Tid = -1;
        }
        OutClauses.push_back(Clause);
    }
    return !OutClauses.empty();
}

#ifdef _WINSOCK2API_
inline bool SendAllSock(SOCKET Sock, const char* Data, size_t Len) {
    size_t Off = 0;
    while (Off < Len) {
        int Sent = send(Sock, Data + Off, (int)(Len - Off), 0);
        if (Sent <= 0) return false;
        Off += (size_t)Sent;
    }
    return true;
}

inline bool SendPacketSock(SOCKET Sock, const std::string& Payload) {
    if (Sock == INVALID_SOCKET) return false;
    uint8_t Sum = 0;
    for (unsigned char C : Payload) Sum = (uint8_t)(Sum + C);
    char Tail[4] = {};
    snprintf(Tail, sizeof(Tail), "#%02x", (unsigned)Sum);
    std::string Frame;
    Frame.reserve(Payload.size() + 4);
    Frame.push_back('$');
    Frame += Payload;
    Frame += Tail;
    return SendAllSock(Sock, Frame.data(), Frame.size());
}

class RspSocketReader {
public:
    static constexpr size_t kBufSize = 4096;
    static constexpr size_t kMaxPacketSize = 0x10000u;
    static constexpr int kMaxChecksumRetries = 8;

    void Reset() { mPos = 0; mLen = 0; }

    bool ReadByte(SOCKET Sock, char& OutCh) {
        if (mPos >= mLen) {
            int N = recv(Sock, mBuf, (int)kBufSize, 0);
            if (N <= 0) return false;
            mPos = 0;
            mLen = (size_t)N;
        }
        OutCh = mBuf[mPos++];
        return true;
    }

    bool PeekCtrlC(SOCKET Sock) {
        if (mPos < mLen) {
            if (mBuf[mPos] == 0x03) {
                mPos++;
                return true;
            }
            return false;
        }
        u_long Avail = 0;
        if (ioctlsocket(Sock, FIONREAD, &Avail) == 0 && Avail > 0) {
            char PeekCh = 0;
            if (recv(Sock, &PeekCh, 1, MSG_PEEK) == 1 && PeekCh == 0x03) {
                recv(Sock, &PeekCh, 1, 0);
                return true;
            }
        }
        return false;
    }

private:
    char mBuf[kBufSize]{};
    size_t mPos = 0;
    size_t mLen = 0;
};

inline bool RecvPacketSockBuffered(
    SOCKET Sock,
    RspSocketReader& Reader,
    bool NoAckMode,
    std::string& OutPayload,
    bool& OutCtrlC)
{
    OutPayload.clear();
    OutCtrlC = false;
    int Retries = 0;
    for (;;) {
        char Ch = 0;
        for (;;) {
            if (!Reader.ReadByte(Sock, Ch)) return false;
            if (Ch == 0x03) { OutCtrlC = true; return true; }
            if (Ch == '$') break;
        }

        OutPayload.clear();
        uint8_t CalcSum = 0;
        bool Oversize = false;
        for (;;) {
            if (!Reader.ReadByte(Sock, Ch)) return false;
            if (Ch == '#') break;
            CalcSum = (uint8_t)(CalcSum + (uint8_t)Ch);
            if (OutPayload.size() < RspSocketReader::kMaxPacketSize) {
                OutPayload.push_back(Ch);
            } else {
                Oversize = true;
            }
        }
        char C1 = 0, C2 = 0;
        if (!Reader.ReadByte(Sock, C1) || !Reader.ReadByte(Sock, C2)) return false;
        int Hi = HexNibble(C1);
        int Lo = HexNibble(C2);
        bool ChecksumOk = (!Oversize && Hi >= 0 && Lo >= 0 && ((uint8_t)((Hi << 4) | Lo) == CalcSum));
        if (ChecksumOk) {
            if (!NoAckMode) SendAllSock(Sock, "+", 1);
            return true;
        }
        if (!NoAckMode) SendAllSock(Sock, "-", 1);
        if (++Retries > RspSocketReader::kMaxChecksumRetries) {
            return false;
        }
    }
}

inline bool RecvPacketSock(SOCKET Sock, bool NoAckMode, std::string& OutPayload, bool& OutCtrlC) {
    RspSocketReader TmpReader;
    return RecvPacketSockBuffered(Sock, TmpReader, NoAckMode, OutPayload, OutCtrlC);
}
#endif

} // namespace GdbStub::detail
