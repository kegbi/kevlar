#include "core/exec/whp_insn_traps.h"

#include "core/exec/whp_coverage.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <queue>
#include <windows.h>

namespace KevlarBackend {
namespace {

constexpr double kHighEntropyThreshold = 6.65;
constexpr uint64_t kLargeExecBytesThreshold = 8ULL * 1024ULL * 1024ULL;
constexpr size_t kEntropyMinSectionBytes = 4096;
constexpr size_t kEntropySampleBudget = 262144;
constexpr size_t kEntropySampleBlockBytes = 4096;

double ComputeSampledShannonEntropy(const uint8_t* Data, size_t Len) {
    if (!Data || Len == 0) return 0.0;
    std::array<uint64_t, 256> Counts{};
    uint64_t Total = 0;

    if (Len <= kEntropySampleBudget) {
        for (size_t I = 0; I < Len; ++I) {
            Counts[Data[I]]++;
        }
        Total = static_cast<uint64_t>(Len);
    } else {
        const size_t NumBlocks = kEntropySampleBudget / kEntropySampleBlockBytes;
        const size_t MaxStart = Len - kEntropySampleBlockBytes;
        for (size_t B = 0; B < NumBlocks; ++B) {
            const size_t Start = (NumBlocks > 1)
                ? static_cast<size_t>((static_cast<uint64_t>(B) * static_cast<uint64_t>(MaxStart)) / (NumBlocks - 1))
                : 0;
            for (size_t I = 0; I < kEntropySampleBlockBytes; ++I) {
                Counts[Data[Start + I]]++;
            }
            Total += static_cast<uint64_t>(kEntropySampleBlockBytes);
        }
    }

    if (Total == 0) return 0.0;
    const double InvTotal = 1.0 / static_cast<double>(Total);
    double Entropy = 0.0;
    for (uint64_t C : Counts) {
        if (C == 0) continue;
        const double P = static_cast<double>(C) * InvTotal;
        Entropy -= P * std::log2(P);
    }
    return Entropy;
}

bool ZydisGprToIdx(ZydisRegister Reg, uint8_t& OutIdx) noexcept {
    switch (Reg) {
    case ZYDIS_REGISTER_RAX: OutIdx = 0;  return true;
    case ZYDIS_REGISTER_RBX: OutIdx = 1;  return true;
    case ZYDIS_REGISTER_RCX: OutIdx = 2;  return true;
    case ZYDIS_REGISTER_RDX: OutIdx = 3;  return true;
    case ZYDIS_REGISTER_RSI: OutIdx = 4;  return true;
    case ZYDIS_REGISTER_RDI: OutIdx = 5;  return true;
    case ZYDIS_REGISTER_RBP: OutIdx = 6;  return true;
    case ZYDIS_REGISTER_RSP: OutIdx = 7;  return true;
    case ZYDIS_REGISTER_R8:  OutIdx = 8;  return true;
    case ZYDIS_REGISTER_R9:  OutIdx = 9;  return true;
    case ZYDIS_REGISTER_R10: OutIdx = 10; return true;
    case ZYDIS_REGISTER_R11: OutIdx = 11; return true;
    case ZYDIS_REGISTER_R12: OutIdx = 12; return true;
    case ZYDIS_REGISTER_R13: OutIdx = 13; return true;
    case ZYDIS_REGISTER_R14: OutIdx = 14; return true;
    case ZYDIS_REGISTER_R15: OutIdx = 15; return true;
    default: return false;
    }
}

bool InAnyExecRange(uint64_t Rva, const std::vector<std::pair<uint64_t, uint64_t>>& Ranges) noexcept {
    for (const auto& [Lo, Hi] : Ranges) {
        if (Rva >= Lo && Rva < Hi) return true;
    }
    return false;
}

void CollectExecRangesAndSeeds(
    const uint8_t* Img,
    uint64_t ImgSize,
    std::vector<std::pair<uint64_t, uint64_t>>& OutRanges,
    std::vector<uint64_t>& OutSeeds)
{
    OutRanges.clear();
    OutSeeds.clear();
    if (!Img || ImgSize == 0) return;

    bool ParsedPe = false;
    if (ImgSize >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Img);
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE && Dos->e_lfanew > 0 &&
            static_cast<uint64_t>(Dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= ImgSize) {
            const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(Img + Dos->e_lfanew);
            if (Nt->Signature == IMAGE_NT_SIGNATURE &&
                Nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                ParsedPe = true;
                const uint64_t SecOff = static_cast<uint64_t>(Dos->e_lfanew) +
                    FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) + Nt->FileHeader.SizeOfOptionalHeader;
                const uint32_t NumSec = Nt->FileHeader.NumberOfSections;
                if (SecOff + static_cast<uint64_t>(NumSec) * sizeof(IMAGE_SECTION_HEADER) <= ImgSize) {
                    const auto* Secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(Img + SecOff);
                    for (uint32_t I = 0; I < NumSec; ++I) {
                        if ((Secs[I].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
                        const uint64_t Lo = Secs[I].VirtualAddress;
                        const uint64_t Span = (std::max)(Secs[I].Misc.VirtualSize, Secs[I].SizeOfRawData);
                        if (Lo >= ImgSize || Span == 0) continue;
                        const uint64_t Hi = (std::min)(ImgSize, Lo + Span);
                        if (Hi > Lo) {
                            OutRanges.emplace_back(Lo, Hi);
                            OutSeeds.push_back(Lo);
                        }
                    }
                }
                const uint64_t Ep = Nt->OptionalHeader.AddressOfEntryPoint;
                if (Ep != 0 && InAnyExecRange(Ep, OutRanges)) {
                    OutSeeds.push_back(Ep);
                }
                // Seed from .pdata RUNTIME_FUNCTION::BeginAddress entries.
                const auto& ExcDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
                if (ExcDir.VirtualAddress != 0 && ExcDir.Size >= sizeof(RUNTIME_FUNCTION) &&
                    static_cast<uint64_t>(ExcDir.VirtualAddress) + ExcDir.Size <= ImgSize) {
                    const size_t Count = ExcDir.Size / sizeof(RUNTIME_FUNCTION);
                    const auto* Rfs = reinterpret_cast<const RUNTIME_FUNCTION*>(Img + ExcDir.VirtualAddress);
                    for (size_t I = 0; I < Count; ++I) {
                        if (InAnyExecRange(Rfs[I].BeginAddress, OutRanges)) {
                            OutSeeds.push_back(Rfs[I].BeginAddress);
                        }
                    }
                }
                // Seed from PE export table RVAs inside executable sections.
                const auto& ExpDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                if (ExpDir.VirtualAddress != 0 && ExpDir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
                    static_cast<uint64_t>(ExpDir.VirtualAddress) + sizeof(IMAGE_EXPORT_DIRECTORY) <= ImgSize) {
                    const auto* Exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(Img + ExpDir.VirtualAddress);
                    const uint64_t FuncsOff = Exp->AddressOfFunctions;
                    const uint64_t FuncsBytes = static_cast<uint64_t>(Exp->NumberOfFunctions) * sizeof(uint32_t);
                    if (FuncsOff != 0 && FuncsOff + FuncsBytes <= ImgSize) {
                        const auto* Funcs = reinterpret_cast<const uint32_t*>(Img + FuncsOff);
                        for (uint32_t I = 0; I < Exp->NumberOfFunctions; ++I) {
                            const uint64_t FnRva = Funcs[I];
                            if (FnRva >= ExpDir.VirtualAddress &&
                                FnRva < static_cast<uint64_t>(ExpDir.VirtualAddress) + ExpDir.Size) {
                                continue; // Forwarder string
                            }
                            if (InAnyExecRange(FnRva, OutRanges)) {
                                OutSeeds.push_back(FnRva);
                            }
                        }
                    }
                }
            }
        }
    }

    if (!ParsedPe) {
        const uint64_t Lo = (ImgSize > 0x1000ULL) ? 0x1000ULL : 0ULL;
        if (ImgSize > Lo) {
            OutRanges.emplace_back(Lo, ImgSize);
            OutSeeds.push_back(Lo);
        }
    }
}

void ReadTrueBytes(
    uint64_t DriverBase,
    const uint8_t* Img,
    uint64_t ImgSize,
    uint64_t Rva,
    uint8_t* OutBuf,
    size_t Len)
{
    const size_t CopyLen = (std::min)(Len, static_cast<size_t>((Rva < ImgSize) ? (ImgSize - Rva) : 0));
    std::memcpy(OutBuf, Img + Rva, CopyLen);
    if (WhpNodeCoverage::Instance().IsArmed()) {
        for (size_t I = 0; I < CopyLen; ++I) {
            uint8_t Orig = 0;
            if (WhpNodeCoverage::Instance().GetOriginalByte(DriverBase + Rva + I, Orig)) {
                OutBuf[I] = Orig;
            }
        }
    }
}

} // namespace

WhpInsnTraps& WhpInsnTraps::Instance() {
    static WhpInsnTraps sInstance;
    return sInstance;
}

bool ParseInsnTrapPolicy(const char* Str, InsnTrapPolicy& Out) noexcept {
    if (!Str || Str[0] == '\0') return false;
    std::string Lower;
    for (const char* P = Str; *P != '\0'; ++P) {
        Lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(*P))));
    }
    if (Lower == "auto") { Out = InsnTrapPolicy::Auto; return true; }
    if (Lower == "on")   { Out = InsnTrapPolicy::On;   return true; }
    if (Lower == "off")  { Out = InsnTrapPolicy::Off;  return true; }
    return false;
}

const char* InsnTrapPolicyName(InsnTrapPolicy Policy) noexcept {
    switch (Policy) {
    case InsnTrapPolicy::Auto: return "auto";
    case InsnTrapPolicy::On:   return "on";
    case InsnTrapPolicy::Off:  return "off";
    default:                   return "auto";
    }
}

ImageIntegrityReport AssessImageIntegrityRisk(const uint8_t* Img, uint64_t ImgSize) {
    ImageIntegrityReport Report{};
    if (!Img || ImgSize < sizeof(IMAGE_DOS_HEADER)) return Report;

    const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Img);
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 ||
        static_cast<uint64_t>(Dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > ImgSize) {
        return Report;
    }
    const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(Img + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE ||
        Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Report;
    }

    const uint64_t SecOff = static_cast<uint64_t>(Dos->e_lfanew) +
        FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) + Nt->FileHeader.SizeOfOptionalHeader;
    const uint32_t NumSec = Nt->FileHeader.NumberOfSections;
    if (SecOff + static_cast<uint64_t>(NumSec) * sizeof(IMAGE_SECTION_HEADER) > ImgSize) {
        return Report;
    }

    const auto* Secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(Img + SecOff);
    for (uint32_t I = 0; I < NumSec; ++I) {
        if ((Secs[I].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        const uint64_t Lo = Secs[I].VirtualAddress;
        const uint64_t Span = (std::max)(Secs[I].Misc.VirtualSize, Secs[I].SizeOfRawData);
        if (Lo >= ImgSize || Span == 0) continue;
        const uint64_t Hi = (std::min)(ImgSize, Lo + Span);
        if (Hi <= Lo) continue;
        const uint64_t EffSpan = Hi - Lo;
        Report.TotalExecBytes += EffSpan;
        if ((Secs[I].Characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            Report.HasWritableExec = true;
        }
        if (EffSpan >= kEntropyMinSectionBytes) {
            const double Ent = ComputeSampledShannonEntropy(Img + Lo, static_cast<size_t>(EffSpan));
            if (Ent > Report.MaxExecEntropy) {
                Report.MaxExecEntropy = Ent;
            }
        }
    }

    if (Report.MaxExecEntropy >= kHighEntropyThreshold) {
        Report.IntegritySensitive = true;
        Report.Reason = "high_entropy_exec_section";
    } else if (Report.TotalExecBytes > kLargeExecBytesThreshold) {
        Report.IntegritySensitive = true;
        Report.Reason = "large_exec_footprint";
    } else if (Report.HasWritableExec) {
        Report.IntegritySensitive = true;
        Report.Reason = "rwx_exec_section";
    }
    return Report;
}

bool WhpInsnTraps::ArmDriverImage(
    uint64_t DriverBase,
    uint8_t* DriverHostBase,
    uint64_t ImageSize,
    KevlarMem::DirtyPageTracker* OptionalTracker,
    InsnTrapPolicy Policy,
    ImageIntegrityReport* OutReport)
{
    Reset();
    if (!DriverHostBase || ImageSize == 0) return false;

    if (Policy == InsnTrapPolicy::Off) {
        if (OutReport) {
            *OutReport = {};
            OutReport->Reason = "disabled_by_policy";
        }
        return true;
    }

    ImageIntegrityReport Report = AssessImageIntegrityRisk(DriverHostBase, ImageSize);
    if (OutReport) {
        *OutReport = Report;
    }
    if (Policy == InsnTrapPolicy::Auto && Report.IntegritySensitive) {
        return true;
    }

    std::vector<std::pair<uint64_t, uint64_t>> ExecRanges;
    std::vector<uint64_t> Seeds;
    CollectExecRangesAndSeeds(DriverHostBase, ImageSize, ExecRanges, Seeds);
    if (ExecRanges.empty() || Seeds.empty()) return true;

    ZydisDecoder Decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        return false;
    }

    std::vector<uint8_t> Visited(static_cast<size_t>(ImageSize), 0);
    std::queue<uint64_t> Work;
    for (uint64_t S : Seeds) {
        if (S < ImageSize && !Visited[static_cast<size_t>(S)]) {
            Visited[static_cast<size_t>(S)] = 1;
            Work.push(S);
        }
    }

    std::lock_guard<std::mutex> Lock(Mu_);
    DriverBase_ = DriverBase;
    DriverHostBase_ = DriverHostBase;
    ImageSize_ = ImageSize;

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    uint8_t DecodeBuf[16] = {};

    while (!Work.empty()) {
        uint64_t Cur = Work.front();
        Work.pop();

        // Linearly follow instruction boundaries from each seed, stopping only on visited bytes or invalid decode.
        for (;;) {
            if (Cur >= ImageSize || !InAnyExecRange(Cur, ExecRanges)) break;
            const size_t Avail = static_cast<size_t>((std::min)(static_cast<uint64_t>(15), ImageSize - Cur));
            ReadTrueBytes(DriverBase, DriverHostBase, ImageSize, Cur, DecodeBuf, Avail);
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, DecodeBuf, Avail, &Instr, Ops)) || Instr.length == 0) {
                break;
            }

            bool Matched = false;
            InsnTrapKind Kind = InsnTrapKind::Rdmsr;
            uint8_t GprIdx = 0;
            uint8_t BaseGpr = 0xFF;
            uint8_t IndexGpr = 0xFF;
            uint8_t Scale = 0;
            int64_t Disp = 0;

            if (Instr.mnemonic == ZYDIS_MNEMONIC_RDMSR) {
                Matched = true;
                Kind = InsnTrapKind::Rdmsr;
            } else if (Instr.mnemonic == ZYDIS_MNEMONIC_WRMSR) {
                Matched = true;
                Kind = InsnTrapKind::Wrmsr;
            } else if (Instr.mnemonic == ZYDIS_MNEMONIC_INVLPG &&
                       Instr.operand_count >= 1 &&
                       Ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                Matched = true;
                Kind = InsnTrapKind::Invlpg;
                if (Ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                    BaseGpr = 0xFE;
                } else if (Ops[0].mem.base != ZYDIS_REGISTER_NONE) {
                    ZydisGprToIdx(Ops[0].mem.base, BaseGpr);
                }
                if (Ops[0].mem.index != ZYDIS_REGISTER_NONE) {
                    if (ZydisGprToIdx(Ops[0].mem.index, IndexGpr)) {
                        Scale = Ops[0].mem.scale;
                    }
                }
                if (Ops[0].mem.disp.has_displacement) {
                    Disp = Ops[0].mem.disp.value;
                }
            } else if (Instr.mnemonic == ZYDIS_MNEMONIC_MOV && Instr.operand_count >= 2) {
                if (Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    if (Ops[1].reg.value == ZYDIS_REGISTER_CR3 && ZydisGprToIdx(Ops[0].reg.value, GprIdx)) {
                        Matched = true;
                        Kind = InsnTrapKind::MovFromCr3;
                    } else if (Ops[0].reg.value == ZYDIS_REGISTER_CR3 && ZydisGprToIdx(Ops[1].reg.value, GprIdx)) {
                        Matched = true;
                        Kind = InsnTrapKind::MovToCr3;
                    }
                }
            }

            if (Matched) {
                const uint64_t Va = DriverBase + Cur;
                if (Sites_.find(Va) == Sites_.end()) {
                    const uint64_t PageOff = Cur & ~(KevlarMem::kDirtyPageSize - 1ULL);
                    const uint64_t PageVa = DriverBase + PageOff;
                    if (PristinePages_.find(PageVa) == PristinePages_.end()) {
                        PageBuf Clean{};
                        const uint64_t CopyLen = (std::min)(KevlarMem::kDirtyPageSize, ImageSize - PageOff);
                        ReadTrueBytes(DriverBase, DriverHostBase, ImageSize, PageOff, Clean.data(), static_cast<size_t>(CopyLen));
                        auto [It, Inserted] = PristinePages_.emplace(PageVa, Clean);
                        if (Inserted && OptionalTracker) {
                            OptionalTracker->ForkCleanPage(PageVa, It->second.data());
                        }
                    }
                    const uint8_t OrigByte = DecodeBuf[0];
                    DriverHostBase[Cur] = 0xCC;
                    InsnTrapSite NewSite{};
                    NewSite.Va = Va;
                    NewSite.Rva = Cur;
                    NewSite.Kind = Kind;
                    NewSite.InsLen = static_cast<uint8_t>(Instr.length);
                    NewSite.GprIdx = GprIdx;
                    NewSite.BaseGpr = BaseGpr;
                    NewSite.IndexGpr = IndexGpr;
                    NewSite.Scale = Scale;
                    NewSite.OrigByte = OrigByte;
                    NewSite.Patched = true;
                    NewSite.Disp = Disp;
                    Sites_.emplace(Va, NewSite);
                }
            }

            // Queue direct branch/call targets in executable ranges for coverage completeness.
            if ((Instr.meta.category == ZYDIS_CATEGORY_COND_BR ||
                 Instr.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                 Instr.meta.category == ZYDIS_CATEGORY_CALL) &&
                Instr.operand_count >= 1 && Ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Ops[0].imm.is_relative) {
                uint64_t TargetRva = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Instr, &Ops[0], Cur, &TargetRva)) &&
                    TargetRva < ImageSize && InAnyExecRange(TargetRva, ExecRanges) &&
                    !Visited[static_cast<size_t>(TargetRva)]) {
                    Visited[static_cast<size_t>(TargetRva)] = 1;
                    Work.push(TargetRva);
                }
            }

            const uint64_t Next = Cur + Instr.length;
            if (Next >= ImageSize || Visited[static_cast<size_t>(Next)]) break;
            Visited[static_cast<size_t>(Next)] = 1;
            Cur = Next;
        }
    }

    ArmedFast_.store(!Sites_.empty(), std::memory_order_release);
    return true;
}

void WhpInsnTraps::RegisterPristinePages(KevlarMem::DirtyPageTracker& Tracker) const {
    std::lock_guard<std::mutex> Lock(Mu_);
    for (const auto& [PageVa, Clean] : PristinePages_) {
        Tracker.ForkCleanPage(PageVa, Clean.data());
    }
}

bool WhpInsnTraps::Lookup(uint64_t CandidateVa, InsnTrapSite& OutSite) const {
    if (!ArmedFast_.load(std::memory_order_acquire)) return false;
    std::lock_guard<std::mutex> Lock(Mu_);
    auto It = Sites_.find(CandidateVa);
    if (It == Sites_.end()) return false;
    OutSite = It->second;
    return true;
}

void WhpInsnTraps::RestoreAll() {
    std::lock_guard<std::mutex> Lock(Mu_);
    if (DriverHostBase_) {
        for (auto& [Va, Site] : Sites_) {
            (void)Va;
            if (Site.Patched && Site.Rva < ImageSize_) {
                DriverHostBase_[Site.Rva] = Site.OrigByte;
                Site.Patched = false;
            }
        }
    }
    ArmedFast_.store(false, std::memory_order_release);
}

size_t WhpInsnTraps::ArmedCount() const {
    std::lock_guard<std::mutex> Lock(Mu_);
    return Sites_.size();
}

void WhpInsnTraps::Reset() {
    RestoreAll();
    std::lock_guard<std::mutex> Lock(Mu_);
    DriverBase_ = 0;
    DriverHostBase_ = nullptr;
    ImageSize_ = 0;
    Sites_.clear();
    PristinePages_.clear();
    ArmedFast_.store(false, std::memory_order_release);
}

} // namespace KevlarBackend
