#include "core/exec/whp_coverage.h"

#include "core/exec/whp_nested_npt.h"
#include <Zydis/Zydis.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace KevlarBackend {
namespace {

std::string TrimAscii(std::string S) {
    auto IsSpace = [](unsigned char C) { return std::isspace(C) != 0; };
    while (!S.empty() && IsSpace(static_cast<unsigned char>(S.front()))) S.erase(S.begin());
    while (!S.empty() && IsSpace(static_cast<unsigned char>(S.back()))) S.pop_back();
    return S;
}

bool ParseU64Token(const std::string& Raw, uint64_t& Out) {
    const std::string S = TrimAscii(Raw);
    if (S.empty() || S[0] == '-' || S[0] == '+') return false;
    int Base = 10;
    const char* Start = S.c_str();
    if (S.size() > 2 && S[0] == '0' && (S[1] == 'x' || S[1] == 'X')) {
        Base = 16;
        Start += 2;
    }
    if (*Start == '\0') return false;
    errno = 0;
    char* End = nullptr;
    const unsigned long long Val = std::strtoull(Start, &End, Base);
    if (errno != 0 || !End || *End != '\0') return false;
    Out = static_cast<uint64_t>(Val);
    return true;
}

std::string FormatHexU64(uint64_t V) {
    std::ostringstream Oss;
    Oss << "0x" << std::hex << V;
    return Oss.str();
}

} // namespace

WhpNodeCoverage& WhpNodeCoverage::Instance() {
    static WhpNodeCoverage sInstance;
    return sInstance;
}

bool WhpNodeCoverage::ParseNodeFile(const std::string& Path, std::vector<uint64_t>& OutRvas, std::string& OutErr) {
    OutRvas.clear();
    OutErr.clear();
    std::ifstream In(Path);
    if (!In.is_open()) {
        OutErr = "failed_to_open_node_file:" + Path;
        return false;
    }
    std::string Line;
    size_t LineNo = 0;
    while (std::getline(In, Line)) {
        ++LineNo;
        const size_t HashPos = Line.find('#');
        if (HashPos != std::string::npos) Line.resize(HashPos);
        const std::string Clean = TrimAscii(Line);
        if (Clean.empty()) continue;
        uint64_t Rva = 0;
        if (!ParseU64Token(Clean, Rva)) {
            OutErr = "invalid_node_rva_line_" + std::to_string(LineNo) + ":" + Clean;
            OutRvas.clear();
            return false;
        }
        OutRvas.push_back(Rva);
    }
    return true;
}

bool WhpNodeCoverage::ParseRangeSpec(const std::string& Spec, uint64_t& OutLo, uint64_t& OutHi) {
    const size_t Colon = Spec.find(':');
    if (Colon == std::string::npos || Spec.find(':', Colon + 1) != std::string::npos) {
        return false;
    }
    uint64_t Lo = 0, Hi = 0;
    if (!ParseU64Token(Spec.substr(0, Colon), Lo)) return false;
    if (!ParseU64Token(Spec.substr(Colon + 1), Hi)) return false;
    if (Hi <= Lo) return false;
    OutLo = Lo;
    OutHi = Hi;
    return true;
}

bool WhpNodeCoverage::DiscoverBasicBlockHeads(
    const uint8_t* ImageHost,
    uint64_t ImageSize,
    uint64_t LoRva,
    uint64_t HiRva,
    std::vector<uint64_t>& OutRvas)
{
    OutRvas.clear();
    if (!ImageHost || ImageSize == 0 || LoRva >= ImageSize || HiRva <= LoRva) return false;
    const uint64_t EndRva = (std::min)(HiRva, ImageSize);

    ZydisDecoder Decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        return false;
    }

    std::vector<uint64_t> Heads;
    if (ImageHost[LoRva] != 0xCC) {
        Heads.push_back(LoRva);
    }

    uint64_t Cur = LoRva;
    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    while (Cur < EndRva) {
        const size_t Avail = static_cast<size_t>(EndRva - Cur);
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&Decoder, ImageHost + Cur, Avail, &Instr, Ops))) {
            ++Cur;
            continue;
        }
        const uint64_t NextRva = Cur + Instr.length;

        const bool IsCondBr = (Instr.meta.category == ZYDIS_CATEGORY_COND_BR);
        const bool IsUncondBr = (Instr.meta.category == ZYDIS_CATEGORY_UNCOND_BR);
        const bool IsCall = (Instr.meta.category == ZYDIS_CATEGORY_CALL);
        const bool IsRet = (Instr.meta.category == ZYDIS_CATEGORY_RET);

        if (IsCondBr || IsUncondBr || IsCall) {
            if (Instr.operand_count >= 1 && Ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && Ops[0].imm.is_relative) {
                uint64_t TargetRva = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&Instr, &Ops[0], Cur, &TargetRva))) {
                    if (TargetRva >= LoRva && TargetRva < EndRva && ImageHost[TargetRva] != 0xCC) {
                        Heads.push_back(TargetRva);
                    }
                }
            }
        }
        if ((IsCondBr || IsUncondBr || IsCall || IsRet) && NextRva < EndRva && ImageHost[NextRva] != 0xCC) {
            Heads.push_back(NextRva);
        }
        Cur = NextRva;
    }

    std::sort(Heads.begin(), Heads.end());
    Heads.erase(std::unique(Heads.begin(), Heads.end()), Heads.end());
    OutRvas = std::move(Heads);
    return true;
}

bool WhpNodeCoverage::ArmNodes(
    uint64_t DriverBase,
    uint8_t* DriverHostBase,
    uint64_t ImageSize,
    const std::vector<uint64_t>& Rvas,
    KevlarMem::DirtyPageTracker* OptionalTracker,
    bool DeferToNptSplit)
{
    Reset();
    if (!DriverHostBase || ImageSize == 0) return false;

    std::lock_guard<std::mutex> Lock(Mu_);
    DriverBase_ = DriverBase;
    DriverHostBase_ = DriverHostBase;
    ImageSize_ = ImageSize;
    HitCount_ = 0;
    NptSplitMode_ = DeferToNptSplit;
    NptSplitBoundCount_ = 0;

    for (uint64_t Rva : Rvas) {
        if (Rva >= ImageSize) continue;
        const uint64_t Va = DriverBase + Rva;
        if (Nodes_.find(Va) != Nodes_.end()) continue;
        const uint8_t OrigByte = DriverHostBase[Rva];
        if (OrigByte == 0xCC) continue; // Preserve genuine guest INT3 instructions.

        const uint64_t PageOff = Rva & ~(KevlarMem::kDirtyPageSize - 1ULL);
        const uint64_t PageVa = DriverBase + PageOff;
        if (PristinePages_.find(PageVa) == PristinePages_.end()) {
            PageBuf Clean{};
            const uint64_t CopyLen = (std::min)(KevlarMem::kDirtyPageSize, ImageSize - PageOff);
            std::memcpy(Clean.data(), DriverHostBase + PageOff, static_cast<size_t>(CopyLen));
            auto [It, Inserted] = PristinePages_.emplace(PageVa, Clean);
            if (Inserted && OptionalTracker) {
                OptionalTracker->ForkCleanPage(PageVa, It->second.data());
            }
        }

        if (!DeferToNptSplit) {
            DriverHostBase[Rva] = 0xCC;
        }
        Nodes_.emplace(Va, NodeEntry{ Rva, OrigByte, !DeferToNptSplit, false });
    }

    ArmedFast_.store(!Nodes_.empty(), std::memory_order_release);
    return true;
}

size_t WhpNodeCoverage::BindNptSplitPages(WhpNestedNptManager& Npt, GvaTranslateFn TranslateFn, void* TranslateCtx) {
    std::lock_guard<std::mutex> Lock(Mu_);
    if (!NptSplitMode_ || Nodes_.empty() || !TranslateFn) return 0;
    BoundNpt_ = &Npt;
    for (auto& [PageVa, Clean] : PristinePages_) {
        if (NptPages_.find(PageVa) != NptPages_.end()) continue;
        uint64_t PageGpa = 0;
        if (!TranslateFn(TranslateCtx, PageVa, PageGpa)) continue;
        uint8_t* ShadowHost = nullptr;
        if (!Npt.ArmSplitExecPage(PageGpa, Clean.data(), ShadowHost) || !ShadowHost) continue;
        NptPages_.emplace(PageVa, NptPageState{ PageGpa & ~0xFFFULL, ShadowHost, 0 });
    }
    for (auto& [Va, Entry] : Nodes_) {
        (void)Va;
        if (Entry.Hit) continue;
        const uint64_t PageVa = (DriverBase_ + Entry.Rva) & ~0xFFFULL;
        auto It = NptPages_.find(PageVa);
        if (It == NptPages_.end() || !It->second.ShadowHost) continue;
        It->second.ShadowHost[Entry.Rva & 0xFFFULL] = 0xCC;
        Entry.Patched = true;
        It->second.RemainingArmed++;
    }
    NptSplitBoundCount_ = NptPages_.size();
    return NptSplitBoundCount_;
}

void WhpNodeCoverage::RegisterPristinePages(KevlarMem::DirtyPageTracker& Tracker) const {
    std::lock_guard<std::mutex> Lock(Mu_);
    for (const auto& [PageVa, Clean] : PristinePages_) {
        Tracker.ForkCleanPage(PageVa, Clean.data());
    }
}

bool WhpNodeCoverage::TryHandleBreakpoint(uint64_t CandidateVa, uint8_t* OutOrigByte, bool* OutReleasedNptPage) {
    if (OutReleasedNptPage) *OutReleasedNptPage = false;
    if (!ArmedFast_.load(std::memory_order_acquire)) return false;
    std::lock_guard<std::mutex> Lock(Mu_);
    auto It = Nodes_.find(CandidateVa);
    if (It == Nodes_.end() || It->second.Hit) return false;
    if (NptSplitMode_) {
        const uint64_t PageVa = CandidateVa & ~0xFFFULL;
        auto Pit = NptPages_.find(PageVa);
        if (Pit != NptPages_.end() && Pit->second.ShadowHost && It->second.Patched) {
            Pit->second.ShadowHost[It->second.Rva & 0xFFFULL] = It->second.OrigByte;
            It->second.Patched = false;
            if (Pit->second.RemainingArmed > 0 && --Pit->second.RemainingArmed == 0) {
                if (BoundNpt_) BoundNpt_->ReleaseSplitExecPage(Pit->second.PageGpa);
                if (OutReleasedNptPage) *OutReleasedNptPage = true;
            }
        }
    } else if (DriverHostBase_ && It->second.Patched && It->second.Rva < ImageSize_) {
        DriverHostBase_[It->second.Rva] = It->second.OrigByte;
        It->second.Patched = false;
    }
    It->second.Hit = true;
    ++HitCount_;
    if (OutOrigByte) *OutOrigByte = It->second.OrigByte;
    return true;
}

bool WhpNodeCoverage::GetOriginalByte(uint64_t Va, uint8_t& OutByte) const {
    if (!ArmedFast_.load(std::memory_order_acquire)) return false;
    std::lock_guard<std::mutex> Lock(Mu_);
    auto It = Nodes_.find(Va);
    if (It == Nodes_.end()) return false;
    OutByte = It->second.OrigByte;
    return true;
}

void WhpNodeCoverage::RecordExternalHit(uint64_t Va) {
    if (!ArmedFast_.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> Lock(Mu_);
    auto It = Nodes_.find(Va);
    if (It == Nodes_.end() || It->second.Hit) return;
    It->second.Hit = true;
    It->second.Patched = false;
    ++HitCount_;
}

void WhpNodeCoverage::RestoreAllUnpatched() {
    std::lock_guard<std::mutex> Lock(Mu_);
    if (DriverHostBase_) {
        for (auto& [Va, Entry] : Nodes_) {
            (void)Va;
            if (Entry.Patched && Entry.Rva < ImageSize_) {
                DriverHostBase_[Entry.Rva] = Entry.OrigByte;
                Entry.Patched = false;
            }
        }
    }
    ArmedFast_.store(false, std::memory_order_release);
}

bool WhpNodeCoverage::WriteReportJson(const std::string& OutPath) const {
    if (OutPath.empty()) return false;
    std::vector<uint64_t> HitRvas;
    std::vector<uint64_t> MissedRvas;
    uint64_t DriverBase = 0;
    size_t ArmedCount = 0;
    size_t HitCount = 0;
    size_t ForkedCount = 0;
    size_t NptSplitCount = 0;
    {
        std::lock_guard<std::mutex> Lock(Mu_);
        DriverBase = DriverBase_;
        ArmedCount = Nodes_.size();
        HitCount = HitCount_;
        ForkedCount = PristinePages_.size();
        NptSplitCount = NptSplitBoundCount_;
        HitRvas.reserve(HitCount_);
        MissedRvas.reserve(Nodes_.size() - HitCount_);
        for (const auto& [Va, Entry] : Nodes_) {
            (void)Va;
            if (Entry.Hit) HitRvas.push_back(Entry.Rva);
            else MissedRvas.push_back(Entry.Rva);
        }
    }
    std::sort(HitRvas.begin(), HitRvas.end());
    std::sort(MissedRvas.begin(), MissedRvas.end());

    std::ofstream Out(OutPath, std::ios::out | std::ios::trunc);
    if (!Out.is_open()) return false;
    Out << "{\n";
    Out << "  \"driver_base\": \"" << FormatHexU64(DriverBase) << "\",\n";
    Out << "  \"armed_nodes\": " << ArmedCount << ",\n";
    Out << "  \"hit_nodes\": " << HitCount << ",\n";
    Out << "  \"pristine_forked_pages\": " << ForkedCount << ",\n";
    Out << "  \"npt_split_pages\": " << NptSplitCount << ",\n";
    Out << "  \"hit_rvas\": [";
    for (size_t I = 0; I < HitRvas.size(); ++I) {
        if (I > 0) Out << ", ";
        Out << "\"" << FormatHexU64(HitRvas[I]) << "\"";
    }
    Out << "],\n";
    Out << "  \"missed_rvas\": [";
    for (size_t I = 0; I < MissedRvas.size(); ++I) {
        if (I > 0) Out << ", ";
        Out << "\"" << FormatHexU64(MissedRvas[I]) << "\"";
    }
    Out << "]\n";
    Out << "}\n";
    return Out.good();
}

WhpNodeCoverage::Stats WhpNodeCoverage::GetStats() const {
    std::lock_guard<std::mutex> Lock(Mu_);
    return Stats{ DriverBase_, Nodes_.size(), HitCount_, PristinePages_.size(), NptSplitBoundCount_ };
}

void WhpNodeCoverage::Reset() {
    RestoreAllUnpatched();
    std::lock_guard<std::mutex> Lock(Mu_);
    NptSplitMode_ = false;
    BoundNpt_ = nullptr;
    DriverBase_ = 0;
    DriverHostBase_ = nullptr;
    ImageSize_ = 0;
    HitCount_ = 0;
    NptSplitBoundCount_ = 0;
    Nodes_.clear();
    PristinePages_.clear();
    NptPages_.clear();
    ArmedFast_.store(false, std::memory_order_release);
}

} // namespace KevlarBackend
