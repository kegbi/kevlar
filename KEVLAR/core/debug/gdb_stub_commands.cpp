#include "core/debug/gdb_stub_commands.h"
#include "core/debug/gdb_stub.h"
#include "core/debug/gdb_stub_regs.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/loader/environment.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "api/io/io_device.h"
#include "api/nt/nt_memory.h"
#include "host/config/config.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <vector>

namespace GdbStub::detail {

namespace {

std::string WideToAscii(const wchar_t* WStr, size_t WLen) {
    if (!WStr || WLen == 0)
        return {};
    std::string Out;
    Out.reserve(WLen);
    for (size_t I = 0; I < WLen && WStr[I] != L'\0'; ++I) {
        wchar_t Ch = WStr[I];
        Out.push_back((Ch >= 0x20 && Ch < 0x7F) ? (char)Ch : '?');
    }
    return Out;
}

std::string WideToAscii(const std::wstring& W) {
    return WideToAscii(W.data(), W.size());
}

const char* IrqlName(uint8_t Irql) {
    switch (Irql) {
    case 0:  return "PASSIVE_LEVEL";
    case 1:  return "APC_LEVEL";
    case 2:  return "DISPATCH_LEVEL";
    case 15: return "HIGH_LEVEL";
    default: return (Irql > 2 && Irql < 15) ? "DIRQL" : "UNKNOWN_IRQL";
    }
}

std::string EncodeHexTextReply(const std::string& Text) {
    std::string Out;
    Out.reserve(Text.size() * 2);
    AppendHexBytes(Out, (const uint8_t*)Text.data(), (int)Text.size());
    return Out;
}

std::string FormatVa2PaReport(uc_engine* TargetUc, const std::string& ArgStr) {
    if (ArgStr.empty())
        return "Usage: monitor va2pa <virtual-address>\n";

    const char* Ptr = ArgStr.c_str();
    while (*Ptr && std::isspace((unsigned char)*Ptr)) ++Ptr;
    if (Ptr[0] == '0' && (Ptr[1] == 'x' || Ptr[1] == 'X')) Ptr += 2;
    char* EndPtr = nullptr;
    uint64_t Va = strtoull(Ptr, &EndPtr, 16);
    if (EndPtr == Ptr)
        return "Invalid hex virtual address.\n";

    if (!TargetUc) TargetUc = UnicornEmu::PrimaryEngine;
    uint64_t Cr3 = 0x1AD002ULL;
    if (TargetUc) uc_reg_read(TargetUc, UC_X86_REG_CR3, &Cr3);
    const uint64_t Cr3Phys = (Cr3 & GuestPageTables::kPtePfnMask) ? (Cr3 & GuestPageTables::kPtePfnMask) : 0x1AD000ULL;
    const uint64_t OwnerProc = ProcessVmManager::GetCurrentProcessSpaceUc();
    GuestPageTables::EnsureHierarchyForProcess(Cr3Phys, OwnerProc);

    const uint32_t Idx0 = (uint32_t)((Va >> 39) & 0x1FFULL);
    const uint32_t Idx1 = (uint32_t)((Va >> 30) & 0x1FFULL);
    const uint32_t Idx2 = (uint32_t)((Va >> 21) & 0x1FFULL);
    const uint32_t Idx3 = (uint32_t)((Va >> 12) & 0x1FFULL);

    char Buf[768] = {};
    const auto* Pml4 = (const uint64_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(Cr3Phys);
    if (!Pml4) {
        snprintf(Buf, sizeof(Buf), "VA=0x%016llx CR3=0x%llx: PML4 physical frame unmapped\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys);
        return Buf;
    }

    const uint64_t Pml4e = Pml4[Idx0];
    if ((Pml4e & 1ULL) == 0) {
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx (Not Present)\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys, Idx0, (unsigned long long)Pml4e);
        return Buf;
    }
    if (Idx0 != GuestPageTables::kSelfRefPml4Index && (Pml4e & GuestPageTables::kPml4eRsvdPsBit) != 0) {
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx (Reserved-Bit Fault: PML4E.PS=1)\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys, Idx0, (unsigned long long)Pml4e);
        return Buf;
    }

    const uint64_t PdptPa = (Idx0 == GuestPageTables::kSelfRefPml4Index) ? Cr3Phys : (Pml4e & GuestPageTables::kPtePfnMask);
    const auto* Pdpt = (const uint64_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(PdptPa);
    if (!Pdpt) {
        snprintf(Buf, sizeof(Buf), "VA=0x%016llx: PDPT PA 0x%llx unmapped\n",
            (unsigned long long)Va, (unsigned long long)PdptPa);
        return Buf;
    }

    const uint64_t Pdpte = Pdpt[Idx1];
    if ((Pdpte & 1ULL) == 0) {
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx\n  PDPT[0x%03x] = 0x%016llx (Not Present)\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys,
            Idx0, (unsigned long long)Pml4e, Idx1, (unsigned long long)Pdpte);
        return Buf;
    }

    const bool IsSelfRefWalk = GuestPageTables::IsSelfRefVa(Va);
    if (!IsSelfRefWalk && (Pdpte & GuestPageTables::kHugePdptePsBit) != 0) {
        if ((Pdpte & GuestPageTables::kHugePdpteRsvdMask) != 0) {
            snprintf(Buf, sizeof(Buf),
                "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx\n  PDPT[0x%03x] = 0x%016llx (Reserved-Bit Fault: PDPTE[29:13] != 0)\n",
                (unsigned long long)Va, (unsigned long long)Cr3Phys,
                Idx0, (unsigned long long)Pml4e, Idx1, (unsigned long long)Pdpte);
            return Buf;
        }
        const uint64_t HugeBasePa = Pdpte & GuestPageTables::kHugePdptePfnMask;
        const uint64_t FinalPa = HugeBasePa + (Va & 0x3FFFFFFFULL);
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx -> PA=0x%016llx [1GB Huge Page PDPTE.PS=1]\n"
            "  CR3         = 0x%016llx\n"
            "  PML4[0x%03x] = 0x%016llx\n"
            "  PDPT[0x%03x] = 0x%016llx (1GB PFN base=0x%llx RW=%u NX=%u)\n",
            (unsigned long long)Va, (unsigned long long)FinalPa,
            (unsigned long long)Cr3Phys,
            Idx0, (unsigned long long)Pml4e,
            Idx1, (unsigned long long)Pdpte,
            (unsigned long long)HugeBasePa,
            (unsigned)((Pdpte >> 1) & 1ULL),
            (unsigned)((Pdpte >> 63) & 1ULL));
        return Buf;
    }

    const uint64_t PdPa = Pdpte & GuestPageTables::kPtePfnMask;
    const auto* Pd = (const uint64_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(PdPa);
    if (!Pd) {
        snprintf(Buf, sizeof(Buf), "VA=0x%016llx: PD PA 0x%llx unmapped\n",
            (unsigned long long)Va, (unsigned long long)PdPa);
        return Buf;
    }

    const uint64_t Pde = Pd[Idx2];
    if ((Pde & 1ULL) == 0) {
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx\n  PDPT[0x%03x] = 0x%016llx\n  PD  [0x%03x] = 0x%016llx (Not Present)\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys,
            Idx0, (unsigned long long)Pml4e, Idx1, (unsigned long long)Pdpte, Idx2, (unsigned long long)Pde);
        return Buf;
    }

    if (!IsSelfRefWalk && (Pde & GuestPageTables::kLargePdePsBit) != 0) {
        if ((Pde & GuestPageTables::kLargePdeRsvdMask) != 0) {
            snprintf(Buf, sizeof(Buf),
                "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx\n  PDPT[0x%03x] = 0x%016llx\n  PD  [0x%03x] = 0x%016llx (Reserved-Bit Fault: PDE[20:13] != 0)\n",
                (unsigned long long)Va, (unsigned long long)Cr3Phys,
                Idx0, (unsigned long long)Pml4e, Idx1, (unsigned long long)Pdpte, Idx2, (unsigned long long)Pde);
            return Buf;
        }
        const uint64_t LargeBasePa = Pde & GuestPageTables::kLargePdePfnMask;
        const uint64_t FinalPa = LargeBasePa + (Va & 0x1FFFFFULL);
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx -> PA=0x%016llx [2MB Large Page PDE.PS=1]\n"
            "  CR3         = 0x%016llx\n"
            "  PML4[0x%03x] = 0x%016llx\n"
            "  PDPT[0x%03x] = 0x%016llx\n"
            "  PD  [0x%03x] = 0x%016llx (2MB PFN base=0x%llx RW=%u NX=%u)\n",
            (unsigned long long)Va, (unsigned long long)FinalPa,
            (unsigned long long)Cr3Phys,
            Idx0, (unsigned long long)Pml4e,
            Idx1, (unsigned long long)Pdpte,
            Idx2, (unsigned long long)Pde,
            (unsigned long long)LargeBasePa,
            (unsigned)((Pde >> 1) & 1ULL),
            (unsigned)((Pde >> 63) & 1ULL));
        return Buf;
    }

    const uint64_t PtPa = Pde & GuestPageTables::kPtePfnMask;
    GuestPageTables::SyncForPhysicalSpan(PtPa, 0x1000ULL);
    const auto* Pt = (const uint64_t*)ProcessVmManager::ResolvePhysAddrToHostPtr(PtPa);
    if (!Pt) {
        snprintf(Buf, sizeof(Buf), "VA=0x%016llx: PT PA 0x%llx unmapped\n",
            (unsigned long long)Va, (unsigned long long)PtPa);
        return Buf;
    }

    const uint64_t Pte = Pt[Idx3];
    if ((Pte & 1ULL) == 0) {
        bool Blocked = false;
        void* HostFallback = GuestPageTables::ResolveEnginePteOverrideHostPtr(TargetUc, Va, Blocked);
        if (!HostFallback && !Blocked)
            HostFallback = ProcessVmManager::ResolveVaToHostPtr(Va & ~0xFFFULL);
        if (HostFallback && !Blocked) {
            uint64_t LazyPa = (ProcessVmManager::GetPhysicalAddressForHostPtr(HostFallback) & ~0xFFFULL) + (Va & 0xFFFULL);
            snprintf(Buf, sizeof(Buf),
                "VA=0x%016llx -> PA=0x%016llx [lazy host-backed page]\n  CR3=0x%016llx PT[0x%03x]=0x%016llx\n",
                (unsigned long long)Va, (unsigned long long)LazyPa,
                (unsigned long long)Cr3Phys, Idx3, (unsigned long long)Pte);
            return Buf;
        }
        snprintf(Buf, sizeof(Buf),
            "VA=0x%016llx CR3=0x%llx\n  PML4[0x%03x] = 0x%016llx\n  PDPT[0x%03x] = 0x%016llx\n  PD  [0x%03x] = 0x%016llx\n  PT  [0x%03x] = 0x%016llx (Not Present)\n",
            (unsigned long long)Va, (unsigned long long)Cr3Phys,
            Idx0, (unsigned long long)Pml4e, Idx1, (unsigned long long)Pdpte,
            Idx2, (unsigned long long)Pde, Idx3, (unsigned long long)Pte);
        return Buf;
    }

    const uint64_t FinalPa = (Pte & GuestPageTables::kPtePfnMask) + (Va & 0xFFFULL);
    snprintf(Buf, sizeof(Buf),
        "VA=0x%016llx -> PA=0x%016llx [4KB Page]\n"
        "  CR3         = 0x%016llx\n"
        "  PML4[0x%03x] = 0x%016llx\n"
        "  PDPT[0x%03x] = 0x%016llx\n"
        "  PD  [0x%03x] = 0x%016llx\n"
        "  PT  [0x%03x] = 0x%016llx (RW=%u US=%u NX=%u)\n",
        (unsigned long long)Va, (unsigned long long)FinalPa,
        (unsigned long long)Cr3Phys,
        Idx0, (unsigned long long)Pml4e,
        Idx1, (unsigned long long)Pdpte,
        Idx2, (unsigned long long)Pde,
        Idx3, (unsigned long long)Pte,
        (unsigned)((Pte >> 1) & 1ULL),
        (unsigned)((Pte >> 2) & 1ULL),
        (unsigned)((Pte >> 63) & 1ULL));
    return Buf;
}

} // namespace

bool ReadGuestBytesForGdb(uc_engine* TargetUc, uint64_t Addr, uint8_t* OutBuf, size_t Len) {
    if (!OutBuf)
        return false;
    if (Len == 0)
        return true;
    if (!TargetUc)
        TargetUc = UnicornEmu::PrimaryEngine;

    size_t Done = 0;
    while (Done < Len) {
        const uint64_t CurVa = Addr + Done;
        const size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        const size_t Chunk = (std::min)(Len - Done, PageRem);

        bool Blocked = false;
        if (void* OvPtr = GuestPageTables::ResolveEnginePteOverrideHostPtr(TargetUc, CurVa, Blocked)) {
            memcpy(OutBuf + Done, OvPtr, Chunk);
            Done += Chunk;
            continue;
        }
        if (Blocked)
            return false;

        if (GuestPageTables::IsSelfRefVa(CurVa)) {
            void* SelfPtr = GuestPageTables::ResolveSelfRefVa(TargetUc, CurVa);
            if (!SelfPtr)
                return false;
            memcpy(OutBuf + Done, SelfPtr, Chunk);
            Done += Chunk;
            continue;
        }
        if (GuestPageTables::IsPfnDatabaseVa(CurVa)) {
            void* PfnPtr = GuestPageTables::ResolvePfnDatabaseVa(TargetUc, CurVa);
            if (!PfnPtr)
                return false;
            memcpy(OutBuf + Done, PfnPtr, Chunk);
            Done += Chunk;
            continue;
        }

        if (TargetUc && uc_mem_read(TargetUc, CurVa, OutBuf + Done, Chunk) == UC_ERR_OK) {
            Done += Chunk;
            continue;
        }

        if (void* HostPtr = ProcessVmManager::ResolveVaToHostPtr(CurVa)) {
            memcpy(OutBuf + Done, HostPtr, Chunk);
            Done += Chunk;
            continue;
        }

        const uint64_t PageVa = CurVa & ~0xFFFULL;
        if ((PageVa == KUSD_BASE_UC || PageVa == KUSD_USER_BASE_UC) && KusdBlock) {
            memcpy(OutBuf + Done, (const uint8_t*)KusdBlock + (CurVa & 0xFFFULL), Chunk);
            Done += Chunk;
            continue;
        }
        if (PageVa >= HYPERSPACE_BASE_UC && PageVa < HYPERSPACE_BASE_UC + HYPERSPACE_SIZE_UC && HyperspaceBlock) {
            memcpy(OutBuf + Done, (const uint8_t*)HyperspaceBlock + (CurVa - HYPERSPACE_BASE_UC), Chunk);
            Done += Chunk;
            continue;
        }
        if (PageVa == HYPERVISOR_SHARED_PAGE_BASE_UC && HypervisorSharedPageBlock) {
            memcpy(OutBuf + Done, (const uint8_t*)HypervisorSharedPageBlock + (CurVa & 0xFFFULL), Chunk);
            Done += Chunk;
            continue;
        }

        return false;
    }
    return true;
}

bool WriteGuestBytesForGdb(uc_engine* TargetUc, uint64_t Addr, const uint8_t* InBuf, size_t Len) {
    if (!InBuf && Len > 0)
        return false;
    if (Len == 0)
        return true;
    if (!TargetUc)
        TargetUc = UnicornEmu::PrimaryEngine;

    size_t Done = 0;
    while (Done < Len) {
        const uint64_t CurVa = Addr + Done;
        const uint64_t PageVa = CurVa & ~0xFFFULL;
        const size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        const size_t Chunk = (std::min)(Len - Done, PageRem);

        bool Blocked = false;
        if (void* OvPtr = GuestPageTables::ResolveEnginePteOverrideHostPtr(TargetUc, CurVa, Blocked)) {
            memcpy(OvPtr, InBuf + Done, Chunk);
            if (TargetUc)
                uc_ctl_remove_cache(TargetUc, PageVa, PageVa + 0x1000ULL);
            Done += Chunk;
            continue;
        }
        if (Blocked)
            return false;

        if (GuestPageTables::IsSelfRefVa(CurVa)) {
            void* SelfPtr = GuestPageTables::ResolveSelfRefVa(TargetUc, CurVa);
            if (!SelfPtr)
                return false;
            size_t SubOff = 0;
            while (SubOff < Chunk) {
                const uint64_t SlotCurVa = CurVa + SubOff;
                const size_t SlotRem = (size_t)(8ULL - (SlotCurVa & 7ULL));
                const size_t SubLen = (std::min)(Chunk - SubOff, SlotRem);
                uint64_t Val = 0;
                memcpy(&Val, InBuf + Done + SubOff, SubLen);
                if (TargetUc)
                    GuestPageTables::ApplySelfRefWriteThrough(TargetUc, SlotCurVa, (int)SubLen, Val);
                memcpy((uint8_t*)SelfPtr + SubOff, InBuf + Done + SubOff, SubLen);
                SubOff += SubLen;
            }
            if (TargetUc)
                GuestPageTables::FlushPendingWriteThrough(TargetUc);
            Done += Chunk;
            continue;
        }
        if (GuestPageTables::IsPfnDatabaseVa(CurVa)) {
            void* PfnPtr = GuestPageTables::ResolvePfnDatabaseVa(TargetUc, CurVa);
            if (!PfnPtr)
                return false;
            memcpy(PfnPtr, InBuf + Done, Chunk);
            Done += Chunk;
            continue;
        }

        bool WroteChunk = false;
        if (TargetUc && uc_mem_write(TargetUc, CurVa, InBuf + Done, Chunk) == UC_ERR_OK) {
            WroteChunk = true;
        } else if (void* HostPtr = ProcessVmManager::ResolveVaToHostPtr(CurVa)) {
            memcpy(HostPtr, InBuf + Done, Chunk);
            WroteChunk = true;
        }
        if (!WroteChunk)
            return false;

        if (TargetUc)
            uc_ctl_remove_cache(TargetUc, PageVa, PageVa + 0x1000ULL);
        Done += Chunk;
    }
    return true;
}

std::string HandleGdbMemReadPacket(uc_engine* TargetUc, const char* Args) {
    char* Comma = nullptr;
    uint64_t Addr = strtoull(Args, &Comma, 16);
    size_t Len = (Comma && *Comma == ',') ? (size_t)strtoull(Comma + 1, nullptr, 16) : 0;
    if (Len == 0)
        return "";
    if (Len > 16384)
        return "E22";

    std::vector<uint8_t> Buf(Len, 0);
    if (!ReadGuestBytesForGdb(TargetUc, Addr, Buf.data(), Len))
        return "E14";

    std::string Out;
    Out.reserve(Len * 2);
    AppendHexBytes(Out, Buf.data(), (int)Len);
    return Out;
}

std::string HandleGdbMemWritePacket(uc_engine* TargetUc, const char* Args) {
    char* Comma = nullptr;
    uint64_t Addr = strtoull(Args, &Comma, 16);
    char* Colon = nullptr;
    size_t Len = (Comma && *Comma == ',') ? (size_t)strtoull(Comma + 1, &Colon, 16) : 0;
    if (!Colon || *Colon != ':' || strlen(Colon + 1) < Len * 2 || Len > 16384)
        return "E22";
    if (Len == 0)
        return "OK";

    std::vector<uint8_t> Raw(Len, 0);
    if (!ParseHexBytes(Colon + 1, (int)Len, Raw.data()))
        return "E22";

    return WriteGuestBytesForGdb(TargetUc, Addr, Raw.data(), Len) ? "OK" : "E14";
}

std::string HandleGdbBinaryMemWritePacket(uc_engine* TargetUc, const std::string& Pkt) {
    if (Pkt.empty() || Pkt[0] != 'X')
        return "E22";

    size_t CommaPos = Pkt.find(',', 1);
    if (CommaPos == std::string::npos)
        return "E22";
    size_t ColonPos = Pkt.find(':', CommaPos + 1);
    if (ColonPos == std::string::npos)
        return "E22";

    std::string AddrStr = Pkt.substr(1, CommaPos - 1);
    std::string LenStr = Pkt.substr(CommaPos + 1, ColonPos - (CommaPos + 1));
    if (AddrStr.empty() || LenStr.empty())
        return "E22";

    char* EndA = nullptr;
    char* EndL = nullptr;
    uint64_t Addr = strtoull(AddrStr.c_str(), &EndA, 16);
    size_t Len = (size_t)strtoull(LenStr.c_str(), &EndL, 16);
    if (EndA == AddrStr.c_str() || EndL == LenStr.c_str() || Len > 16384)
        return "E22";

    if (Len == 0)
        return "OK";

    std::vector<uint8_t> Decoded;
    Decoded.reserve(Len);
    for (size_t I = ColonPos + 1; I < Pkt.size(); ++I) {
        uint8_t B = (uint8_t)Pkt[I];
        if (B == 0x7du) {
            if (I + 1 >= Pkt.size())
                return "E22";
            B = (uint8_t)((uint8_t)Pkt[++I] ^ 0x20u);
        }
        Decoded.push_back(B);
    }
    if (Decoded.size() != Len)
        return "E22";

    return WriteGuestBytesForGdb(TargetUc, Addr, Decoded.data(), Len) ? "OK" : "E14";
}

std::string HandleGdbMonitorPacket(uc_engine* TargetUc, const std::string& Pkt, uc_engine* TrapUc) {
    if (Pkt.rfind("qRcmd,", 0) != 0)
        return "";
    const std::string HexCmd = Pkt.substr(6);
    if ((HexCmd.size() & 1u) != 0u)
        return "E22";

    std::string Cmd;
    Cmd.resize(HexCmd.size() / 2);
    if (!Cmd.empty() && !ParseHexBytes(HexCmd.c_str(), (int)Cmd.size(), (uint8_t*)Cmd.data()))
        return "E22";

    while (!Cmd.empty() && std::isspace((unsigned char)Cmd.front())) Cmd.erase(Cmd.begin());
    while (!Cmd.empty() && std::isspace((unsigned char)Cmd.back())) Cmd.pop_back();

    std::string Lower = Cmd;
    for (char& Ch : Lower) Ch = (char)std::tolower((unsigned char)Ch);

    if (Lower.empty() || Lower == "help") {
        return EncodeHexTextReply(
            "KEVLAR GDB monitor commands:\n"
            "  monitor help           - list available monitor commands\n"
            "  monitor info modules   - list target driver and mapped kernel modules\n"
            "  monitor va2pa <va>     - walk active CR3 page tables (4KB, 2MB & 1GB) for <va>\n"
            "  monitor cr3            - display CR0/CR3/CR4 and active EPROCESS\n"
            "  monitor irql           - display current IRQL, CR8, CPU index, and KPCR\n"
            "  monitor threads        - list primary and spawned kernel threads\n"
            "  monitor devices        - list guest-created DEVICE_OBJECTs and symlinks\n");
    }

    if (Lower == "info modules" || Lower == "modules") {
        std::ostringstream Os;
        uint64_t DrvBase = DRIVER_BASE_UC;
        uint64_t DrvSize = KevlarGlobal::LayoutSpans.ImageEndRva;
        {
            uint64_t AllocBase = 0, AllocSz = 0;
            void* AllocHost = nullptr;
            if (UnicornMem::FindAllocation(DRIVER_BASE_UC, AllocBase, AllocHost, AllocSz))
                DrvSize = AllocSz;
        }
        char Line[256] = {};
        snprintf(Line, sizeof(Line), "0x%016llx - 0x%016llx  [target driver] (size=0x%llx)\n",
            (unsigned long long)DrvBase, (unsigned long long)(DrvBase + DrvSize), (unsigned long long)DrvSize);
        Os << Line;
        for (const auto& Mod : UnicornEmu::MappedSysMods) {
            snprintf(Line, sizeof(Line), "0x%016llx - 0x%016llx  %s (size=0x%llx)\n",
                (unsigned long long)Mod.UcBase,
                (unsigned long long)(Mod.UcBase + Mod.Size),
                Mod.Name.c_str(),
                (unsigned long long)Mod.Size);
            Os << Line;
        }
        if (Environment::environment_module.size() > UnicornEmu::MappedSysMods.size()) {
            snprintf(Line, sizeof(Line), "(+%zu total PsLoadedModuleList entries)\n",
                Environment::environment_module.size());
            Os << Line;
        }
        return EncodeHexTextReply(Os.str());
    }

    if (Lower == "cr3") {
        if (!TargetUc) TargetUc = UnicornEmu::PrimaryEngine;
        uint64_t Cr0 = 0, Cr3 = 0, Cr4 = 0;
        if (TargetUc) {
            uc_reg_read(TargetUc, UC_X86_REG_CR0, &Cr0);
            uc_reg_read(TargetUc, UC_X86_REG_CR3, &Cr3);
            uc_reg_read(TargetUc, UC_X86_REG_CR4, &Cr4);
        }
        uint64_t ProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
        char Buf[256] = {};
        snprintf(Buf, sizeof(Buf),
            "CR3=0x%016llx (PML4 PA=0x%llx) CR0=0x%016llx CR4=0x%016llx EPROCESS=0x%016llx\n",
            (unsigned long long)Cr3,
            (unsigned long long)(Cr3 & GuestPageTables::kPtePfnMask),
            (unsigned long long)Cr0,
            (unsigned long long)Cr4,
            (unsigned long long)ProcUc);
        return EncodeHexTextReply(Buf);
    }

    if (Lower == "irql") {
        if (!TargetUc) TargetUc = UnicornEmu::PrimaryEngine;
        uint8_t Irql = TargetUc ? UnicornEmu::GetEngineIrql(TargetUc) : 0;
        uint64_t Cr8 = Irql, GsBase = KPCR_BASE_UC;
        if (TargetUc) {
            uc_reg_read(TargetUc, UC_X86_REG_CR8, &Cr8);
            uc_reg_read(TargetUc, UC_X86_REG_GS_BASE, &GsBase);
        }
        uint32_t CpuNum = 0;
        if (const auto* HostCpu = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL)) {
            CpuNum = *HostCpu;
        }
        char Buf[256] = {};
        snprintf(Buf, sizeof(Buf),
            "IRQL=%u (%s) CR8=0x%llx CPU=%u KPCR=0x%016llx\n",
            (unsigned)Irql, IrqlName(Irql), (unsigned long long)Cr8, CpuNum, (unsigned long long)GsBase);
        return EncodeHexTextReply(Buf);
    }

    if (Lower == "va2pa" || Lower.rfind("va2pa ", 0) == 0) {
        std::string Arg = (Cmd.size() > 5) ? Cmd.substr(5) : std::string();
        return EncodeHexTextReply(FormatVa2PaReport(TargetUc, Arg));
    }

    if (Lower == "threads") {
        struct ThreadRow {
            uint64_t GuestTid = 0;
            bool Finished = false;
            bool Running = false;
            uint64_t EthreadUcAddr = 0;
            uint64_t StartRoutine = 0;
            uc_engine* Engine = nullptr;
        };
        std::vector<ThreadRow> Rows;
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            Rows.reserve(UnicornThread::ThreadByIdMap.size());
            for (const auto& [GuestTid, Ctx] : UnicornThread::ThreadByIdMap) {
                if (!Ctx) continue;
                ThreadRow R;
                R.GuestTid = GuestTid;
                R.Finished = Ctx->Finished.load(std::memory_order_acquire);
                R.Running = Ctx->Running;
                R.EthreadUcAddr = Ctx->EthreadUcAddr;
                R.StartRoutine = Ctx->StartRoutine;
                R.Engine = Ctx->Engine;
                Rows.push_back(R);
            }
        }

        std::ostringstream Os;
        char Line[256] = {};
        uint64_t PRip = 0, PRsp = 0;
        GdbStub::SnapshotEngineRegInfo(UnicornEmu::PrimaryEngine, TrapUc, PRip, PRsp);
        snprintf(Line, sizeof(Line),
            "TID=0x4 [primary] ETHREAD=0x%016llx RIP=0x%016llx RSP=0x%016llx\n",
            (unsigned long long)ETHREAD_BASE_UC, (unsigned long long)PRip, (unsigned long long)PRsp);
        Os << Line;

        for (const auto& R : Rows) {
            uint64_t TRip = 0, TRsp = 0;
            if (R.Engine && !R.Finished) {
                GdbStub::SnapshotEngineRegInfo(R.Engine, TrapUc, TRip, TRsp);
            }
            snprintf(Line, sizeof(Line),
                "TID=0x%llx [%s] ETHREAD=0x%016llx Start=0x%016llx RIP=0x%016llx RSP=0x%016llx\n",
                (unsigned long long)R.GuestTid,
                R.Finished ? "finished" : (R.Running ? "running" : "suspended"),
                (unsigned long long)R.EthreadUcAddr,
                (unsigned long long)R.StartRoutine,
                (unsigned long long)TRip,
                (unsigned long long)TRsp);
            Os << Line;
        }
        return EncodeHexTextReply(Os.str());
    }

    if (Lower == "devices" || Lower == "info devices") {
        std::ostringstream Os;
        std::lock_guard<std::mutex> DLock(DeviceTracker::DeviceLock);
        if (DeviceTracker::Devices.empty()) {
            Os << "No guest DEVICE_OBJECTs created yet.\n";
        } else {
            char Line[384] = {};
            for (const auto& D : DeviceTracker::Devices) {
                std::string DevA = WideToAscii(D.DeviceName);
                std::string SymA = WideToAscii(D.SymLinkName);
                snprintf(Line, sizeof(Line),
                    "DEVICE_OBJECT=0x%016llx type=0x%x name=\"%s\" symlink=\"%s\"\n",
                    (unsigned long long)D.UcAddr,
                    (unsigned)D.DeviceType,
                    DevA.c_str(),
                    SymA.c_str());
                Os << Line;
            }
        }
        return EncodeHexTextReply(Os.str());
    }

    return EncodeHexTextReply("Unknown monitor command: " + Cmd + " (try 'monitor help')\n");
}

bool TryHandleGdbQueryPacket(
    const std::string& Pkt,
    uint64_t TrapTid,
    uc_engine* TargetUc,
    bool& InOutNoAckMode,
    std::string& OutResp,
    uc_engine* TrapUc)
{
    if (Pkt.rfind("qSupported", 0) == 0) {
        OutResp = "PacketSize=4000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+";
        return true;
    }
    if (Pkt == "QStartNoAckMode") {
        InOutNoAckMode = true;
        OutResp = "OK";
        return true;
    }
    if (Pkt.rfind("qXfer:features:read:target.xml:", 0) == 0) {
        const char* Args = Pkt.c_str() + 31;
        char* Comma = nullptr;
        size_t Off = (size_t)strtoull(Args, &Comma, 16);
        size_t Len = (Comma && *Comma == ',') ? (size_t)strtoull(Comma + 1, nullptr, 16) : 4096;
        size_t XmlLen = strlen(kTargetXml);
        if (Off >= XmlLen) {
            OutResp = "l";
        } else {
            size_t Avail = XmlLen - Off;
            size_t Chunk = (Avail < Len) ? Avail : Len;
            OutResp.clear();
            OutResp.push_back((Off + Chunk >= XmlLen) ? 'l' : 'm');
            OutResp.append(kTargetXml + Off, Chunk);
        }
        return true;
    }
    if (Pkt == "qsThreadInfo") {
        OutResp = "l";
        return true;
    }
    if (Pkt == "qC") {
        char Buf[32] = {};
        snprintf(Buf, sizeof(Buf), "QC%llx", (unsigned long long)TrapTid);
        OutResp = Buf;
        return true;
    }
    if (Pkt.rfind("qAttached", 0) == 0) {
        OutResp = "1";
        return true;
    }
    if (Pkt == "qOffsets") {
        char Buf[128] = {};
        snprintf(Buf, sizeof(Buf), "Text=%llx;Data=%llx;Bss=%llx",
            (unsigned long long)DRIVER_BASE_UC,
            (unsigned long long)DRIVER_BASE_UC,
            (unsigned long long)DRIVER_BASE_UC);
        OutResp = Buf;
        return true;
    }
    if (Pkt.rfind("qRcmd,", 0) == 0) {
        OutResp = HandleGdbMonitorPacket(TargetUc, Pkt, TrapUc);
        return true;
    }
    return false;
}

} // namespace GdbStub::detail
