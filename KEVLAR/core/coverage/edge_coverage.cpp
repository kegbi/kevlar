#include "core/coverage/edge_coverage.h"

#include <Logger/Logger.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace EdgeCoverage {

namespace detail {
    std::atomic<bool> gEnabled{false};
}

namespace {

constexpr size_t kAflMapSize = 65536u;

struct EdgeKey {
    uint64_t From;
    uint64_t To;
    bool operator==(const EdgeKey& Other) const noexcept {
        return From == Other.From && To == Other.To;
    }
};

struct EdgeKeyHash {
    size_t operator()(const EdgeKey& K) const noexcept {
        uint64_t H = K.From ^ (K.To * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL);
        H ^= H >> 30;
        H *= 0xBF58476D1CE4E5B9ULL;
        H ^= H >> 27;
        return (size_t)H;
    }
};

inline uint16_t HashAddr16(uint64_t Addr) noexcept {
    uint64_t X = Addr;
    X ^= X >> 30;
    X *= 0xBF58476D1CE4E5B9ULL;
    X ^= X >> 27;
    X *= 0x94D049BB133111EBULL;
    X ^= X >> 31;
    return (uint16_t)(X & 0xFFFFu);
}

struct ThreadState {
    uint64_t Epoch = 0;
    uint64_t LastBlock = 0;
    uint16_t LastLoc = 0;
    std::unordered_map<EdgeKey, uint64_t, EdgeKeyHash> Edges;
    std::vector<uint8_t> Bitmap;

    ThreadState() : Bitmap(kAflMapSize, 0u) {}
};

std::mutex gStateMu;
std::atomic<uint64_t> gEpoch{1};
std::vector<std::shared_ptr<ThreadState>> gThreadStates;
std::unordered_set<EdgeKey, EdgeKeyHash> gBaselineEdges;
std::string gAflBitmapPath;
std::string gCoverageOutPath;
std::string gCoverageBasePath;
Stats gLastStats{};
bool gFinalized = false;

bool LoadBaselineFile(const std::string& Path, std::unordered_set<EdgeKey, EdgeKeyHash>& Out) {
    std::ifstream In(Path, std::ios::binary);
    if (!In.is_open()) {
        return false;
    }
    std::string Line;
    while (std::getline(In, Line)) {
        if (Line.empty() || Line[0] == '#') continue;
        if (Line.rfind("from\t", 0) == 0) continue;
        size_t Tab = Line.find('\t');
        if (Tab == std::string::npos) continue;
        std::string FromStr = Line.substr(0, Tab);
        size_t Tab2 = Line.find('\t', Tab + 1);
        std::string ToStr = (Tab2 == std::string::npos) ? Line.substr(Tab + 1) : Line.substr(Tab + 1, Tab2 - Tab - 1);
        char* End1 = nullptr;
        char* End2 = nullptr;
        unsigned long long FromVal = std::strtoull(FromStr.c_str(), &End1, 0);
        unsigned long long ToVal = std::strtoull(ToStr.c_str(), &End2, 0);
        if (End1 != FromStr.c_str() && End2 != ToStr.c_str()) {
            Out.insert({ (uint64_t)FromVal, (uint64_t)ToVal });
        }
    }
    return true;
}

ThreadState& GetThreadState() {
    static thread_local std::shared_ptr<ThreadState> sLocal;
    const uint64_t CurEpoch = gEpoch.load(std::memory_order_acquire);
    if (!sLocal || sLocal->Epoch != CurEpoch) {
        sLocal = std::make_shared<ThreadState>();
        sLocal->Epoch = CurEpoch;
        std::lock_guard<std::mutex> Guard(gStateMu);
        gThreadStates.push_back(sLocal);
    }
    return *sLocal;
}

} // namespace

bool Initialize(const std::string& AflBitmapPath,
                const std::string& CoverageOutPath,
                const std::string& CoverageBasePath) {
    Reset();
    const bool WantAny = !AflBitmapPath.empty() || !CoverageOutPath.empty() || !CoverageBasePath.empty();
    if (!WantAny) {
        return true;
    }

    std::lock_guard<std::mutex> Guard(gStateMu);
    gAflBitmapPath = AflBitmapPath;
    gCoverageOutPath = CoverageOutPath;
    gCoverageBasePath = CoverageBasePath;
    gBaselineEdges.clear();
    if (!CoverageBasePath.empty()) {
        if (!LoadBaselineFile(CoverageBasePath, gBaselineEdges)) {
            Logger::Log("{RED}[COV] Failed to load coverage baseline: %s{RESET}\n", CoverageBasePath.c_str());
            return false;
        }
        Logger::Log("{CYN}[COV] Loaded %zu baseline edges from %s{RESET}\n",
            gBaselineEdges.size(), CoverageBasePath.c_str());
    }
    detail::gEnabled.store(true, std::memory_order_release);
    return true;
}

void RecordBlock(uint64_t Addr) {
    if (!IsEnabled()) return;
    ThreadState& Ts = GetThreadState();
    const uint64_t From = Ts.LastBlock;
    Ts.LastBlock = Addr;
    Ts.Edges[{ From, Addr }] += 1u;

    const uint16_t CurLoc = HashAddr16(Addr);
    const size_t Idx = (size_t)((Ts.LastLoc ^ CurLoc) & 0xFFFFu);
    Ts.LastLoc = (uint16_t)(CurLoc >> 1);
    if (Ts.Bitmap[Idx] < 255u) {
        Ts.Bitmap[Idx] = (uint8_t)(Ts.Bitmap[Idx] + 1u);
    }
}

bool Finalize(Stats& OutStats) {
    if (!IsEnabled()) {
        std::lock_guard<std::mutex> Guard(gStateMu);
        OutStats = gLastStats;
        return true;
    }

    std::string AflPath;
    std::string CovOutPath;
    std::string CovBasePath;
    std::vector<std::shared_ptr<ThreadState>> States;
    std::unordered_set<EdgeKey, EdgeKeyHash> Baseline;
    {
        std::lock_guard<std::mutex> Guard(gStateMu);
        if (gFinalized) {
            OutStats = gLastStats;
            return true;
        }
        AflPath = gAflBitmapPath;
        CovOutPath = gCoverageOutPath;
        CovBasePath = gCoverageBasePath;
        States = gThreadStates;
        Baseline = gBaselineEdges;
    }

    std::unordered_map<EdgeKey, uint64_t, EdgeKeyHash> MergedEdges;
    std::vector<uint8_t> MergedBitmap(kAflMapSize, 0u);
    uint64_t TotalHits = 0;

    for (const auto& Ts : States) {
        if (!Ts) continue;
        for (const auto& [Edge, Count] : Ts->Edges) {
            MergedEdges[Edge] += Count;
            TotalHits += Count;
        }
        for (size_t I = 0; I < kAflMapSize; ++I) {
            uint32_t Sum = (uint32_t)MergedBitmap[I] + (uint32_t)Ts->Bitmap[I];
            MergedBitmap[I] = (uint8_t)(Sum > 255u ? 255u : Sum);
        }
    }

    uint32_t NonZero = 0;
    for (uint8_t B : MergedBitmap) {
        if (B != 0) ++NonZero;
    }

    uint64_t NewEdges = 0;
    if (!Baseline.empty()) {
        for (const auto& [Edge, Count] : MergedEdges) {
            (void)Count;
            if (!Baseline.contains(Edge)) ++NewEdges;
        }
    } else {
        NewEdges = (uint64_t)MergedEdges.size();
    }

    bool Ok = true;
    if (!AflPath.empty()) {
        std::ofstream Out(AflPath, std::ios::binary | std::ios::trunc);
        if (!Out.is_open()) {
            Logger::Log("{RED}[COV] Failed to write AFL bitmap: %s{RESET}\n", AflPath.c_str());
            Ok = false;
        } else {
            Out.write((const char*)MergedBitmap.data(), (std::streamsize)MergedBitmap.size());
            Ok = Ok && Out.good();
        }
    }

    if (!CovOutPath.empty()) {
        std::vector<std::pair<EdgeKey, uint64_t>> Sorted(MergedEdges.begin(), MergedEdges.end());
        std::sort(Sorted.begin(), Sorted.end(), [](const auto& A, const auto& B) {
            if (A.first.From != B.first.From) return A.first.From < B.first.From;
            return A.first.To < B.first.To;
        });
        std::ofstream Out(CovOutPath, std::ios::binary | std::ios::trunc);
        if (!Out.is_open()) {
            Logger::Log("{RED}[COV] Failed to write coverage TSV: %s{RESET}\n", CovOutPath.c_str());
            Ok = false;
        } else {
            Out << "from\tto\thits\n";
            char LineBuf[128] = {};
            for (const auto& [Edge, Count] : Sorted) {
                int Len = snprintf(LineBuf, sizeof(LineBuf), "0x%llx\t0x%llx\t%llu\n",
                    (unsigned long long)Edge.From, (unsigned long long)Edge.To, (unsigned long long)Count);
                if (Len > 0) Out.write(LineBuf, Len);
            }
            Ok = Ok && Out.good();
        }
    }

    Stats S{};
    S.Enabled = true;
    S.UniqueEdges = (uint64_t)MergedEdges.size();
    S.TotalHits = TotalHits;
    S.NewEdges = NewEdges;
    S.BaselineEdges = (uint64_t)Baseline.size();
    S.AflBitmapNonZero = NonZero;
    S.AflBitmapPath = AflPath;
    S.CoverageOutPath = CovOutPath;
    S.CoverageBasePath = CovBasePath;

    {
        std::lock_guard<std::mutex> Guard(gStateMu);
        gLastStats = S;
        gFinalized = true;
    }

    Logger::Log("{CYN}[COV] unique_edges=%llu total_hits=%llu new_edges=%llu baseline=%llu afl_nonzero=%u{RESET}\n",
        (unsigned long long)S.UniqueEdges,
        (unsigned long long)S.TotalHits,
        (unsigned long long)S.NewEdges,
        (unsigned long long)S.BaselineEdges,
        S.AflBitmapNonZero);

    OutStats = S;
    return Ok;
}

Stats GetStats() {
    std::lock_guard<std::mutex> Guard(gStateMu);
    return gLastStats;
}

void Reset() {
    detail::gEnabled.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> Guard(gStateMu);
    gEpoch.fetch_add(1, std::memory_order_acq_rel);
    gThreadStates.clear();
    gBaselineEdges.clear();
    gAflBitmapPath.clear();
    gCoverageOutPath.clear();
    gCoverageBasePath.clear();
    gLastStats = {};
    gFinalized = false;
}

} // namespace EdgeCoverage
