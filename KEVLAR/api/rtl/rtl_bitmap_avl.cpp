#include "include/common.h"
#include "api/rtl/rtl_bitmap_avl.h"
#include "api/rtl/rtl_misc.h"
#include "api/ex/ex_sync.h"
#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

struct GuestRtlBitMap {
    ULONG SizeOfBitMap;
    ULONG Pad;
    uint64_t Buffer;
};

struct GuestRtlBitMapRun {
    ULONG StartingIndex;
    ULONG NumberOfBits;
};

static bool ReadBitMap(PVOID BitMapHeader, GuestRtlBitMap& OutHdr, uint32_t*& OutBuf, ULONG& OutWords) {
    OutBuf = nullptr;
    OutWords = 0;
    if (!BitMapHeader) return false;
    auto* HostHdr = (const GuestRtlBitMap*)UcPtr(BitMapHeader);
    if (!HostHdr) return false;
    OutHdr = *HostHdr;
    if (OutHdr.SizeOfBitMap == 0) return true;
    OutBuf = (uint32_t*)UnicornMem::UcToHost(OutHdr.Buffer);
    if (!OutBuf) return false;
    OutWords = (OutHdr.SizeOfBitMap + 31u) >> 5;
    return true;
}

static inline bool TestBitRaw(const uint32_t* Buf, ULONG Idx) {
    return ((Buf[Idx >> 5] >> (Idx & 31u)) & 1u) != 0;
}

static inline void SetBitRaw(uint32_t* Buf, ULONG Idx) {
    Buf[Idx >> 5] |= (1u << (Idx & 31u));
}

static inline void ClearBitRaw(uint32_t* Buf, ULONG Idx) {
    Buf[Idx >> 5] &= ~(1u << (Idx & 31u));
}

void h_RtlInitializeBitMap(PVOID BitMapHeader, PULONG BitMapBuffer, ULONG SizeOfBitMap) {
    auto* HostHdr = (GuestRtlBitMap*)UcPtr(BitMapHeader);
    if (!HostHdr) return;
    HostHdr->SizeOfBitMap = SizeOfBitMap;
    HostHdr->Pad = 0;
    HostHdr->Buffer = (uint64_t)BitMapBuffer;
}

void h_RtlSetBit(PVOID BitMapHeader, ULONG BitNumber) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (ReadBitMap(BitMapHeader, Hdr, Buf, Words) && Buf && BitNumber < Hdr.SizeOfBitMap)
        SetBitRaw(Buf, BitNumber);
}

void h_RtlClearBit(PVOID BitMapHeader, ULONG BitNumber) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (ReadBitMap(BitMapHeader, Hdr, Buf, Words) && Buf && BitNumber < Hdr.SizeOfBitMap)
        ClearBitRaw(Buf, BitNumber);
}

BOOLEAN h_RtlTestBit(PVOID BitMapHeader, ULONG BitNumber) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (ReadBitMap(BitMapHeader, Hdr, Buf, Words) && Buf && BitNumber < Hdr.SizeOfBitMap)
        return TestBitRaw(Buf, BitNumber) ? TRUE : FALSE;
    return FALSE;
}

void h_RtlSetBits(PVOID BitMapHeader, ULONG StartingIndex, ULONG NumberToSet) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf || NumberToSet == 0 || StartingIndex >= Hdr.SizeOfBitMap) return;
    uint64_t End64 = (std::min)((uint64_t)Hdr.SizeOfBitMap, (uint64_t)StartingIndex + (uint64_t)NumberToSet);
    for (uint64_t I = StartingIndex; I < End64; ++I) SetBitRaw(Buf, (ULONG)I);
}

void h_RtlClearBits(PVOID BitMapHeader, ULONG StartingIndex, ULONG NumberToClear) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf || NumberToClear == 0 || StartingIndex >= Hdr.SizeOfBitMap) return;
    uint64_t End64 = (std::min)((uint64_t)Hdr.SizeOfBitMap, (uint64_t)StartingIndex + (uint64_t)NumberToClear);
    for (uint64_t I = StartingIndex; I < End64; ++I) ClearBitRaw(Buf, (ULONG)I);
}

void h_RtlSetAllBits(PVOID BitMapHeader) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf || Words == 0) return;
    memset(Buf, 0xFF, (size_t)Words * sizeof(uint32_t));
}

void h_RtlClearAllBits(PVOID BitMapHeader) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf || Words == 0) return;
    memset(Buf, 0, (size_t)Words * sizeof(uint32_t));
}

static ULONG FindBitsCommon(const uint32_t* Buf, ULONG TotalBits, ULONG NumberToFind, ULONG HintIndex, bool WantSet) {
    if (!Buf || TotalBits == 0 || NumberToFind > TotalBits) return 0xFFFFFFFFu;
    if (NumberToFind == 0) return (HintIndex < TotalBits) ? HintIndex : 0u;
    if (HintIndex >= TotalBits) HintIndex = 0;

    auto ScanRange = [&](ULONG Start, ULONG Limit) -> ULONG {
        ULONG RunStart = 0, RunLen = 0;
        for (ULONG I = Start; I < Limit; ++I) {
            if (TestBitRaw(Buf, I) == WantSet) {
                if (RunLen == 0) RunStart = I;
                if (++RunLen == NumberToFind) return RunStart;
            } else {
                RunLen = 0;
            }
        }
        return 0xFFFFFFFFu;
    };

    ULONG Found = ScanRange(HintIndex, TotalBits);
    if (Found != 0xFFFFFFFFu) return Found;
    if (HintIndex > 0) {
        uint64_t WrapLimit64 = (std::min)((uint64_t)TotalBits, (uint64_t)HintIndex + (uint64_t)NumberToFind - 1ULL);
        Found = ScanRange(0, (ULONG)WrapLimit64);
    }
    return Found;
}

ULONG h_RtlFindSetBits(PVOID BitMapHeader, ULONG NumberToFind, ULONG HintIndex) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) return 0xFFFFFFFFu;
    return FindBitsCommon(Buf, Hdr.SizeOfBitMap, NumberToFind, HintIndex, true);
}

ULONG h_RtlFindClearBits(PVOID BitMapHeader, ULONG NumberToFind, ULONG HintIndex) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) return 0xFFFFFFFFu;
    return FindBitsCommon(Buf, Hdr.SizeOfBitMap, NumberToFind, HintIndex, false);
}

ULONG h_RtlFindSetBitsAndClear(PVOID BitMapHeader, ULONG NumberToFind, ULONG HintIndex) {
    ULONG Idx = h_RtlFindSetBits(BitMapHeader, NumberToFind, HintIndex);
    if (Idx != 0xFFFFFFFFu && NumberToFind > 0) h_RtlClearBits(BitMapHeader, Idx, NumberToFind);
    return Idx;
}

ULONG h_RtlFindClearBitsAndSet(PVOID BitMapHeader, ULONG NumberToFind, ULONG HintIndex) {
    ULONG Idx = h_RtlFindClearBits(BitMapHeader, NumberToFind, HintIndex);
    if (Idx != 0xFFFFFFFFu && NumberToFind > 0) h_RtlSetBits(BitMapHeader, Idx, NumberToFind);
    return Idx;
}

ULONG h_RtlNumberOfSetBits(PVOID BitMapHeader) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf || Hdr.SizeOfBitMap == 0) return 0;
    ULONG Count = 0;
    ULONG FullWords = Hdr.SizeOfBitMap >> 5;
    for (ULONG W = 0; W < FullWords; ++W) Count += (ULONG)std::popcount(Buf[W]);
    ULONG Rem = Hdr.SizeOfBitMap & 31u;
    if (Rem > 0) Count += (ULONG)std::popcount(Buf[FullWords] & ((1u << Rem) - 1u));
    return Count;
}

ULONG h_RtlNumberOfClearBits(PVOID BitMapHeader) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) return 0;
    ULONG Set = h_RtlNumberOfSetBits(BitMapHeader);
    return (Hdr.SizeOfBitMap >= Set) ? (Hdr.SizeOfBitMap - Set) : 0u;
}

ULONG h_RtlNumberOfSetBitsUlongPtr(ULONG_PTR Target) {
    return (ULONG)std::popcount((uint64_t)Target);
}

BOOLEAN h_RtlAreBitsSet(PVOID BitMapHeader, ULONG StartingIndex, ULONG Length) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) return FALSE;
    if (StartingIndex >= Hdr.SizeOfBitMap || Length > Hdr.SizeOfBitMap - StartingIndex) return FALSE;
    for (ULONG I = 0; I < Length; ++I) {
        if (!TestBitRaw(Buf, StartingIndex + I)) return FALSE;
    }
    return TRUE;
}

BOOLEAN h_RtlAreBitsClear(PVOID BitMapHeader, ULONG StartingIndex, ULONG Length) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) return FALSE;
    if (StartingIndex >= Hdr.SizeOfBitMap || Length > Hdr.SizeOfBitMap - StartingIndex) return FALSE;
    for (ULONG I = 0; I < Length; ++I) {
        if (TestBitRaw(Buf, StartingIndex + I)) return FALSE;
    }
    return TRUE;
}

ULONG h_RtlFindFirstRunClear(PVOID BitMapHeader, PULONG StartingIndex) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    auto* HostStart = StartingIndex ? UcPtr(StartingIndex) : nullptr;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) {
        if (HostStart) *HostStart = 0;
        return 0;
    }
    ULONG I = 0;
    while (I < Hdr.SizeOfBitMap && TestBitRaw(Buf, I)) ++I;
    if (I >= Hdr.SizeOfBitMap) {
        if (HostStart) *HostStart = Hdr.SizeOfBitMap;
        return 0;
    }
    ULONG Start = I;
    while (I < Hdr.SizeOfBitMap && !TestBitRaw(Buf, I)) ++I;
    if (HostStart) *HostStart = Start;
    return I - Start;
}

ULONG h_RtlFindLongestRunClear(PVOID BitMapHeader, PULONG StartingIndex) {
    GuestRtlBitMap Hdr{}; uint32_t* Buf = nullptr; ULONG Words = 0;
    auto* HostStart = StartingIndex ? UcPtr(StartingIndex) : nullptr;
    if (!ReadBitMap(BitMapHeader, Hdr, Buf, Words) || !Buf) {
        if (HostStart) *HostStart = 0;
        return 0;
    }
    ULONG BestLen = 0, BestStart = 0, I = 0;
    while (I < Hdr.SizeOfBitMap) {
        while (I < Hdr.SizeOfBitMap && TestBitRaw(Buf, I)) ++I;
        ULONG Start = I;
        while (I < Hdr.SizeOfBitMap && !TestBitRaw(Buf, I)) ++I;
        ULONG Len = I - Start;
        if (Len > BestLen) { BestLen = Len; BestStart = Start; }
    }
    if (HostStart) *HostStart = BestStart;
    return BestLen;
}

CHAR h_RtlFindMostSignificantBit(ULONG64 Set) {
    if (Set == 0) return -1;
    return (CHAR)(63 - std::countl_zero(Set));
}

CHAR h_RtlFindLeastSignificantBit(ULONG64 Set) {
    if (Set == 0) return -1;
    return (CHAR)std::countr_zero(Set);
}

USHORT h_RtlCaptureStackBackTrace(ULONG FramesToSkip, ULONG FramesToCapture, PVOID* BackTrace, PULONG BackTraceHash) {
    auto* HostHash = BackTraceHash ? UcPtr(BackTraceHash) : nullptr;
    if (HostHash) *HostHash = 0;
    if (!BackTrace || FramesToCapture == 0) return 0;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return 0;

    uint64_t CtxUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(CONTEXT) + 32, 'btCR');
    auto* HostCtx = CtxUc ? (PCONTEXT)UnicornMem::UcToHost(CtxUc) : nullptr;
    if (!CtxUc || !HostCtx) {
        if (CtxUc) UnicornMem::FreePool(Uc, CtxUc);
        return 0;
    }
    h_RtlCaptureContext((PCONTEXT)CtxUc);

    USHORT Captured = 0;
    ULONG Skipped = 0;
    ULONG Hash = 0;
    for (ULONG Step = 0; Step < FramesToSkip + FramesToCapture && Step < 128; ++Step) {
        uint64_t Rip = HostCtx->Rip;
        if (Rip == 0 || Rip == SENTINEL_RET_ADDR) break;
        if (Skipped < FramesToSkip) {
            Skipped++;
        } else {
            uint64_t OutSlotUc = (uint64_t)BackTrace + (uint64_t)Captured * sizeof(uint64_t);
            if (!UnicornMem::WriteGuestBytes(Uc, OutSlotUc, &Rip, sizeof(Rip))) break;
            Hash += (ULONG)(Rip ^ (Rip >> 32));
            Captured++;
            if (Captured >= FramesToCapture) break;
        }
        uint64_t ImgBase = 0;
        PRUNTIME_FUNCTION Rf = h_RtlLookupFunctionEntry(Rip, &ImgBase, nullptr);
        if (!Rf || !ImgBase) {
            uint64_t RetAddr = 0;
            if (!UnicornMem::ReadGuestBytes(Uc, HostCtx->Rsp, &RetAddr, sizeof(RetAddr)) || RetAddr == 0)
                break;
            HostCtx->Rip = RetAddr;
            HostCtx->Rsp += 8;
        } else {
            uint64_t EstFrame = 0;
            PVOID Hd = nullptr;
            h_RtlVirtualUnwind(0, ImgBase, Rip, Rf, (PCONTEXT)CtxUc, &Hd, &EstFrame, nullptr);
        }
    }

    UnicornMem::FreePool(Uc, CtxUc);
    if (HostHash) *HostHash = Hash;
    return Captured;
}

// ---------- RTL_AVL_TABLE (exact x64 WDK layout) ----------
#pragma pack(push, 8)
struct GuestBalancedLinks {
    uint64_t Parent;
    uint64_t LeftChild;
    uint64_t RightChild;
    signed char Balance;
    uint8_t Reserved[3];
    uint32_t Pad;
};
static_assert(sizeof(GuestBalancedLinks) == 0x20, "RTL_BALANCED_LINKS must be 0x20 bytes");

struct GuestAvlTable {
    GuestBalancedLinks BalancedRoot; // RightChild = root node
    uint64_t OrderedPointer;
    ULONG WhichOrderedElement;
    ULONG NumberGenericTableElements;
    ULONG DepthOfTree;
    ULONG Pad0;
    uint64_t RestartKey;
    ULONG DeleteCount;
    ULONG Pad1;
    uint64_t CompareRoutine;
    uint64_t AllocateRoutine;
    uint64_t FreeRoutine;
    uint64_t TableContext;
};
static_assert(sizeof(GuestAvlTable) == 0x68, "RTL_AVL_TABLE must be 0x68 bytes");
#pragma pack(pop)

constexpr uint64_t kAvlHdrBytes = sizeof(GuestBalancedLinks);

static int AvlCompare(uint64_t TableUc, uint64_t CompareFn, uint64_t FirstDataUc, uint64_t SecondDataUc) {
    uint64_t Ret = 2; // GenericEqual
    UnicornEmu::InvokeGuestFunction(CompareFn, TableUc, FirstDataUc, SecondDataUc, 0, 3, &Ret, 0);
    // RTL_GENERIC_COMPARE_RESULTS: GenericLessThan=0, GenericGreaterThan=1, GenericEqual=2
    uint32_t R = (uint32_t)Ret;
    if (R == 0) return -1;
    if (R == 1) return 1;
    return 0;
}

static uint64_t AvlAllocNode(uint64_t TableUc, uint64_t AllocFn, ULONG ByteSize) {
    uint64_t Ret = 0;
    if (UnicornEmu::InvokeGuestFunction(AllocFn, TableUc, (uint64_t)ByteSize, 0, 0, 2, &Ret, 0))
        return Ret;
    return 0;
}

static void AvlFreeNode(uint64_t TableUc, uint64_t FreeFn, uint64_t NodeUc) {
    if (!FreeFn || !NodeUc) return;
    UnicornEmu::InvokeGuestFunction(FreeFn, TableUc, NodeUc, 0, 0, 2, nullptr, 0);
}

static GuestBalancedLinks* NodeHdr(uint64_t NodeUc) {
    return NodeUc ? (GuestBalancedLinks*)UnicornMem::UcToHost(NodeUc) : nullptr;
}

static constexpr int kMaxAvlDepth = 1024;

static int AvlHeight(uint64_t NodeUc, int Depth = 0) {
    if (Depth > kMaxAvlDepth) return 0;
    auto* H = NodeHdr(NodeUc);
    if (!H) return 0;
    return 1 + (std::max)(AvlHeight(H->LeftChild, Depth + 1), AvlHeight(H->RightChild, Depth + 1));
}

static void AvlCollectInOrder(uint64_t NodeUc, std::vector<uint64_t>& OutNodes, int Depth = 0) {
    if (Depth > kMaxAvlDepth) return;
    auto* H = NodeHdr(NodeUc);
    if (!H) return;
    AvlCollectInOrder(H->LeftChild, OutNodes, Depth + 1);
    OutNodes.push_back(NodeUc);
    AvlCollectInOrder(H->RightChild, OutNodes, Depth + 1);
}

static void AvlUpdateBalance(uint64_t NodeUc) {
    if (auto* H = NodeHdr(NodeUc)) {
        int Diff = AvlHeight(H->RightChild) - AvlHeight(H->LeftChild);
        if (Diff < -1) Diff = -1;
        if (Diff > 1) Diff = 1;
        H->Balance = (signed char)Diff;
    }
}

static uint64_t AvlRotateLeft(uint64_t XUc) {
    auto* X = NodeHdr(XUc);
    if (!X) return 0;
    uint64_t YUc = X->RightChild;
    auto* Y = NodeHdr(YUc);
    if (!Y) return XUc;
    uint64_t B = Y->LeftChild;
    Y->LeftChild = XUc;
    Y->Parent = X->Parent;
    X->RightChild = B;
    X->Parent = YUc;
    if (auto* BH = NodeHdr(B)) BH->Parent = XUc;
    AvlUpdateBalance(XUc);
    AvlUpdateBalance(YUc);
    return YUc;
}

static uint64_t AvlRotateRight(uint64_t YUc) {
    auto* Y = NodeHdr(YUc);
    if (!Y) return 0;
    uint64_t XUc = Y->LeftChild;
    auto* X = NodeHdr(XUc);
    if (!X) return YUc;
    uint64_t B = X->RightChild;
    X->RightChild = YUc;
    X->Parent = Y->Parent;
    Y->LeftChild = B;
    Y->Parent = XUc;
    if (auto* BH = NodeHdr(B)) BH->Parent = YUc;
    AvlUpdateBalance(YUc);
    AvlUpdateBalance(XUc);
    return XUc;
}

static uint64_t AvlRebalance(uint64_t NodeUc) {
    auto* N = NodeHdr(NodeUc);
    if (!N) return 0;
    int Bf = AvlHeight(N->RightChild) - AvlHeight(N->LeftChild);
    if (Bf > 1) {
        auto* R = NodeHdr(N->RightChild);
        if (R && AvlHeight(R->LeftChild) > AvlHeight(R->RightChild))
            N->RightChild = AvlRotateRight(N->RightChild);
        return AvlRotateLeft(NodeUc);
    }
    if (Bf < -1) {
        auto* L = NodeHdr(N->LeftChild);
        if (L && AvlHeight(L->RightChild) > AvlHeight(L->LeftChild))
            N->LeftChild = AvlRotateLeft(N->LeftChild);
        return AvlRotateRight(NodeUc);
    }
    AvlUpdateBalance(NodeUc);
    return NodeUc;
}

static uint64_t AvlInsertRec(uint64_t TableUc, uint64_t CompareFn, uint64_t CurUc, uint64_t NewNodeUc, uint64_t ParentUc, int Depth = 0) {
    if (Depth > kMaxAvlDepth) return CurUc;
    if (!CurUc) {
        if (auto* NH = NodeHdr(NewNodeUc)) {
            NH->Parent = ParentUc;
            NH->LeftChild = 0;
            NH->RightChild = 0;
            NH->Balance = 0;
        }
        return NewNodeUc;
    }
    auto* Cur = NodeHdr(CurUc);
    if (!Cur) return NewNodeUc;
    int Cmp = AvlCompare(TableUc, CompareFn, NewNodeUc + kAvlHdrBytes, CurUc + kAvlHdrBytes);
    Cur = NodeHdr(CurUc);
    if (!Cur) return CurUc;
    if (Cmp < 0) {
        Cur->LeftChild = AvlInsertRec(TableUc, CompareFn, Cur->LeftChild, NewNodeUc, CurUc, Depth + 1);
    } else {
        Cur->RightChild = AvlInsertRec(TableUc, CompareFn, Cur->RightChild, NewNodeUc, CurUc, Depth + 1);
    }
    uint64_t NewRoot = AvlRebalance(CurUc);
    if (auto* RH = NodeHdr(NewRoot)) RH->Parent = ParentUc;
    return NewRoot;
}

static uint64_t AvlRemoveRec(uint64_t TableUc, uint64_t CompareFn, uint64_t CurUc, uint64_t TargetNodeUc, uint64_t ParentUc, int Depth = 0) {
    if (!CurUc || Depth > kMaxAvlDepth) return CurUc;
    auto* Cur = NodeHdr(CurUc);
    if (!Cur) return 0;
    if (CurUc == TargetNodeUc) {
        if (!Cur->LeftChild || !Cur->RightChild) {
            uint64_t Child = Cur->LeftChild ? Cur->LeftChild : Cur->RightChild;
            if (auto* CH = NodeHdr(Child)) CH->Parent = ParentUc;
            return Child;
        }
        uint64_t Succ = Cur->RightChild;
        for (int Steps = 0; Steps < kMaxAvlDepth; ++Steps) {
            auto* SH = NodeHdr(Succ);
            if (!SH || !SH->LeftChild) break;
            Succ = SH->LeftChild;
        }
        Cur->RightChild = AvlRemoveRec(TableUc, CompareFn, Cur->RightChild, Succ, CurUc, Depth + 1);
        Cur = NodeHdr(CurUc);
        auto* SH = NodeHdr(Succ);
        if (!Cur || !SH) return CurUc;
        SH->LeftChild = Cur->LeftChild;
        SH->RightChild = Cur->RightChild;
        SH->Parent = ParentUc;
        if (auto* LH = NodeHdr(SH->LeftChild)) LH->Parent = Succ;
        if (auto* RH = NodeHdr(SH->RightChild)) RH->Parent = Succ;
        uint64_t Rebal = AvlRebalance(Succ);
        if (auto* Rb = NodeHdr(Rebal)) Rb->Parent = ParentUc;
        return Rebal;
    }
    int Cmp = AvlCompare(TableUc, CompareFn, TargetNodeUc + kAvlHdrBytes, CurUc + kAvlHdrBytes);
    Cur = NodeHdr(CurUc);
    if (!Cur) return CurUc;
    if (Cmp < 0) Cur->LeftChild = AvlRemoveRec(TableUc, CompareFn, Cur->LeftChild, TargetNodeUc, CurUc, Depth + 1);
    else Cur->RightChild = AvlRemoveRec(TableUc, CompareFn, Cur->RightChild, TargetNodeUc, CurUc, Depth + 1);
    uint64_t Rebal = AvlRebalance(CurUc);
    if (auto* Rb = NodeHdr(Rebal)) Rb->Parent = ParentUc;
    return Rebal;
}

static uint64_t AvlFindNode(uint64_t TableUc, const GuestAvlTable* T, uint64_t BufferUc) {
    uint64_t Cur = T->BalancedRoot.RightChild;
    for (ULONG Guard = 0; Cur && Guard < 1024; ++Guard) {
        int Cmp = AvlCompare(TableUc, T->CompareRoutine, BufferUc, Cur + kAvlHdrBytes);
        if (Cmp == 0) return Cur;
        auto* H = NodeHdr(Cur);
        if (!H) break;
        Cur = (Cmp < 0) ? H->LeftChild : H->RightChild;
    }
    return 0;
}

void h_RtlInitializeGenericTableAvl(PVOID Table, PVOID CompareRoutine, PVOID AllocateRoutine, PVOID FreeRoutine, PVOID TableContext) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    if (!T) return;
    memset(T, 0, sizeof(*T));
    T->BalancedRoot.Parent = (uint64_t)Table;
    T->CompareRoutine = (uint64_t)CompareRoutine;
    T->AllocateRoutine = (uint64_t)AllocateRoutine;
    T->FreeRoutine = (uint64_t)FreeRoutine;
    T->TableContext = (uint64_t)TableContext;
}

PVOID h_RtlInsertElementGenericTableAvl(PVOID Table, PVOID Buffer, ULONG BufferSize, PBOOLEAN NewElement) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    auto* HostNew = NewElement ? UcPtr(NewElement) : nullptr;
    if (HostNew) *HostNew = FALSE;
    if (!T || !Buffer || !T->CompareRoutine || !T->AllocateRoutine) return nullptr;

    uint64_t TableUc = (uint64_t)Table;
    uint64_t Existing = AvlFindNode(TableUc, T, (uint64_t)Buffer);
    if (Existing) {
        return (PVOID)(Existing + kAvlHdrBytes);
    }

    if ((uint64_t)BufferSize > 0xFFFFFFFFULL - kAvlHdrBytes)
        return nullptr;
    uint64_t NodeUc = AvlAllocNode(TableUc, T->AllocateRoutine, (ULONG)(kAvlHdrBytes + BufferSize));
    auto* HostNode = NodeUc ? (uint8_t*)UnicornMem::UcToHost(NodeUc) : nullptr;
    if (!NodeUc || !HostNode) return nullptr;
    memset(HostNode, 0, (size_t)kAvlHdrBytes);
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (BufferSize > 0) {
        if (const void* Src = UnicornMem::UcToHost((uint64_t)Buffer)) memcpy(HostNode + kAvlHdrBytes, Src, BufferSize);
        else if (Uc) uc_mem_read(Uc, (uint64_t)Buffer, HostNode + kAvlHdrBytes, BufferSize);
    }

    T->BalancedRoot.RightChild = AvlInsertRec(TableUc, T->CompareRoutine, T->BalancedRoot.RightChild, NodeUc, TableUc);
    T->NumberGenericTableElements++;
    T->DepthOfTree = (ULONG)AvlHeight(T->BalancedRoot.RightChild);
    if (HostNew) *HostNew = TRUE;
    return (PVOID)(NodeUc + kAvlHdrBytes);
}

PVOID h_RtlLookupElementGenericTableAvl(PVOID Table, PVOID Buffer) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    if (!T || !Buffer || !T->CompareRoutine) return nullptr;
    uint64_t NodeUc = AvlFindNode((uint64_t)Table, T, (uint64_t)Buffer);
    return NodeUc ? (PVOID)(NodeUc + kAvlHdrBytes) : nullptr;
}

BOOLEAN h_RtlDeleteElementGenericTableAvl(PVOID Table, PVOID Buffer) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    if (!T || !Buffer || !T->CompareRoutine) return FALSE;
    uint64_t TableUc = (uint64_t)Table;
    uint64_t NodeUc = AvlFindNode(TableUc, T, (uint64_t)Buffer);
    if (!NodeUc) return FALSE;
    T->BalancedRoot.RightChild = AvlRemoveRec(TableUc, T->CompareRoutine, T->BalancedRoot.RightChild, NodeUc, TableUc);
    if (T->NumberGenericTableElements > 0) T->NumberGenericTableElements--;
    T->DeleteCount++;
    T->DepthOfTree = (ULONG)AvlHeight(T->BalancedRoot.RightChild);
    if (T->RestartKey == NodeUc) T->RestartKey = 0;
    AvlFreeNode(TableUc, T->FreeRoutine, NodeUc);
    return TRUE;
}

PVOID h_RtlEnumerateGenericTableWithoutSplayingAvl(PVOID Table, PVOID* RestartKey) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    auto* HostRk = RestartKey ? (uint64_t*)UcPtr(RestartKey) : nullptr;
    if (!T || !HostRk) return nullptr;
    std::vector<uint64_t> Nodes;
    AvlCollectInOrder(T->BalancedRoot.RightChild, Nodes);
    if (Nodes.empty()) { *HostRk = 0; return nullptr; }
    uint64_t Cur = *HostRk;
    if (Cur == 0) {
        *HostRk = Nodes[0];
        return (PVOID)(Nodes[0] + kAvlHdrBytes);
    }
    for (size_t I = 0; I < Nodes.size(); ++I) {
        if (Nodes[I] == Cur) {
            if (I + 1 < Nodes.size()) {
                *HostRk = Nodes[I + 1];
                return (PVOID)(Nodes[I + 1] + kAvlHdrBytes);
            }
            *HostRk = 0;
            return nullptr;
        }
    }
    *HostRk = 0;
    return nullptr;
}

PVOID h_RtlEnumerateGenericTableAvl(PVOID Table, BOOLEAN Restart) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    if (!T) return nullptr;
    std::vector<uint64_t> Nodes;
    AvlCollectInOrder(T->BalancedRoot.RightChild, Nodes);
    if (Nodes.empty()) { T->RestartKey = 0; return nullptr; }
    if (Restart || T->RestartKey == 0) {
        T->RestartKey = Nodes[0];
        return (PVOID)(Nodes[0] + kAvlHdrBytes);
    }
    for (size_t I = 0; I < Nodes.size(); ++I) {
        if (Nodes[I] == T->RestartKey) {
            if (I + 1 < Nodes.size()) {
                T->RestartKey = Nodes[I + 1];
                return (PVOID)(Nodes[I + 1] + kAvlHdrBytes);
            }
            T->RestartKey = 0;
            return nullptr;
        }
    }
    T->RestartKey = 0;
    return nullptr;
}

PVOID h_RtlGetElementGenericTableAvl(PVOID Table, ULONG I) {
    auto* T = (GuestAvlTable*)UcPtr(Table);
    if (!T || I >= T->NumberGenericTableElements) return nullptr;
    std::vector<uint64_t> Nodes;
    AvlCollectInOrder(T->BalancedRoot.RightChild, Nodes);
    if (I >= Nodes.size()) return nullptr;
    return (PVOID)(Nodes[I] + kAvlHdrBytes);
}

ULONG h_RtlNumberGenericTableElementsAvl(PVOID Table) {
    auto* T = (const GuestAvlTable*)UcPtr(Table);
    return T ? T->NumberGenericTableElements : 0u;
}

BOOLEAN h_RtlIsGenericTableEmptyAvl(PVOID Table) {
    auto* T = (const GuestAvlTable*)UcPtr(Table);
    return (!T || T->NumberGenericTableElements == 0) ? TRUE : FALSE;
}

} // namespace

void RtlBitmapAvl::RegisterRtlBitmapAvlExports() {
    Provider::AddFuncImpl("RtlInitializeBitMap", h_RtlInitializeBitMap);
    Provider::AddFuncImpl("RtlSetBit", h_RtlSetBit);
    Provider::AddFuncImpl("RtlClearBit", h_RtlClearBit);
    Provider::AddFuncImpl("RtlTestBit", h_RtlTestBit);
    Provider::AddFuncImpl("RtlSetBits", h_RtlSetBits);
    Provider::AddFuncImpl("RtlClearBits", h_RtlClearBits);
    Provider::AddFuncImpl("RtlSetAllBits", h_RtlSetAllBits);
    Provider::AddFuncImpl("RtlClearAllBits", h_RtlClearAllBits);
    Provider::AddFuncImpl("RtlFindSetBits", h_RtlFindSetBits);
    Provider::AddFuncImpl("RtlFindClearBits", h_RtlFindClearBits);
    Provider::AddFuncImpl("RtlFindSetBitsAndClear", h_RtlFindSetBitsAndClear);
    Provider::AddFuncImpl("RtlFindClearBitsAndSet", h_RtlFindClearBitsAndSet);
    Provider::AddFuncImpl("RtlNumberOfSetBits", h_RtlNumberOfSetBits);
    Provider::AddFuncImpl("RtlNumberOfClearBits", h_RtlNumberOfClearBits);
    Provider::AddFuncImpl("RtlNumberOfSetBitsUlongPtr", h_RtlNumberOfSetBitsUlongPtr);
    Provider::AddFuncImpl("RtlAreBitsSet", h_RtlAreBitsSet);
    Provider::AddFuncImpl("RtlAreBitsClear", h_RtlAreBitsClear);
    Provider::AddFuncImpl("RtlFindFirstRunClear", h_RtlFindFirstRunClear);
    Provider::AddFuncImpl("RtlFindLongestRunClear", h_RtlFindLongestRunClear);
    Provider::AddFuncImpl("RtlFindMostSignificantBit", h_RtlFindMostSignificantBit);
    Provider::AddFuncImpl("RtlFindLeastSignificantBit", h_RtlFindLeastSignificantBit);
    Provider::AddFuncImpl("RtlCaptureStackBackTrace", h_RtlCaptureStackBackTrace);

    // SList export aliases reusing existing ex_sync.cpp helpers
    Provider::AddFuncImpl("InitializeSListHead", h_RtlInitializeSListHead);
    Provider::AddFuncImpl("InterlockedPushEntrySList", h_ExpInterlockedPushEntrySList);
    Provider::AddFuncImpl("InterlockedPopEntrySList", h_ExpInterlockedPopEntrySList);
    Provider::AddFuncImpl("InterlockedFlushSList", h_ExpInterlockedFlushSList);
    Provider::AddFuncImpl("QueryDepthSList", h_ExQueryDepthSList);

    // RTL_AVL_TABLE
    Provider::AddFuncImpl("RtlInitializeGenericTableAvl", h_RtlInitializeGenericTableAvl);
    Provider::AddFuncImpl("RtlInsertElementGenericTableAvl", h_RtlInsertElementGenericTableAvl);
    Provider::AddFuncImpl("RtlLookupElementGenericTableAvl", h_RtlLookupElementGenericTableAvl);
    Provider::AddFuncImpl("RtlDeleteElementGenericTableAvl", h_RtlDeleteElementGenericTableAvl);
    Provider::AddFuncImpl("RtlEnumerateGenericTableAvl", h_RtlEnumerateGenericTableAvl);
    Provider::AddFuncImpl("RtlEnumerateGenericTableWithoutSplayingAvl", h_RtlEnumerateGenericTableWithoutSplayingAvl);
    Provider::AddFuncImpl("RtlGetElementGenericTableAvl", h_RtlGetElementGenericTableAvl);
    Provider::AddFuncImpl("RtlNumberGenericTableElementsAvl", h_RtlNumberGenericTableElementsAvl);
    Provider::AddFuncImpl("RtlIsGenericTableEmptyAvl", h_RtlIsGenericTableEmptyAvl);
}
