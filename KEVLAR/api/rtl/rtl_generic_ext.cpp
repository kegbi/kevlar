#include "include/common.h"
#include "api/rtl/rtl_generic_ext.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <vector>

namespace {

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

// ---------- Version helpers ----------

BOOLEAN h_RtlIsNtDdiVersionAvailable(ULONG Version) {
    const auto Os = KevlarTelemetry::GetEffectiveOsVersion();
    uint32_t Major = Os.Major & 0xFFu;
    uint32_t Minor = Os.Minor & 0xFFu;
    uint32_t Build = Os.Build;
    uint32_t CurrentDdi = (Major << 24) | (Minor << 16);
    if (Major == 10u) {
        if (Build >= 26100u) CurrentDdi = 0x0A000010u;
        else if (Build >= 22621u) CurrentDdi = 0x0A00000Cu;
        else if (Build >= 22000u) CurrentDdi = 0x0A00000Bu;
        else if (Build >= 19041u) CurrentDdi = 0x0A000008u;
        else if (Build >= 18362u) CurrentDdi = 0x0A000007u;
        else if (Build >= 17763u) CurrentDdi = 0x0A000006u;
        else CurrentDdi = 0x0A000000u;
    }
    return (Version <= CurrentDdi) ? TRUE : FALSE;
}

BOOLEAN h_RtlIsServicePackVersionInstalled(ULONG Version) {
    const auto Os = KevlarTelemetry::GetEffectiveOsVersion();
    uint32_t ReqOs = Version & 0xFFFF0000u;
    uint32_t ReqSp = Version & 0x0000FFFFu;
    uint32_t CurOs = ((Os.Major & 0xFFu) << 24) | ((Os.Minor & 0xFFu) << 16);
    return (ReqOs == CurOs && ReqSp == 0u) ? TRUE : FALSE;
}

// ---------- Case / string / hash helpers ----------

CHAR h_RtlUpperChar(CHAR Character) {
    unsigned char C = (unsigned char)Character;
    if (C >= 'a' && C <= 'z') return (CHAR)(C - ('a' - 'A'));
    return Character;
}

struct GuestAnsiString {
    USHORT Length;
    USHORT MaximumLength;
    ULONG Pad;
    uint64_t Buffer;
};

void h_RtlUpperString(PVOID DestinationString, const void* SourceString) {
    if (!DestinationString || !SourceString) return;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return;
    GuestAnsiString Dst{}, Src{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)DestinationString, &Dst, sizeof(Dst)) ||
        !UnicornMem::ReadGuestBytes(Uc, (uint64_t)SourceString, &Src, sizeof(Src)))
        return;
    USHORT CopyLen = (std::min)(Src.Length, Dst.MaximumLength);
    if (CopyLen > 0 && Src.Buffer && Dst.Buffer) {
        std::vector<uint8_t> Buf(CopyLen);
        if (UnicornMem::ReadGuestBytes(Uc, Src.Buffer, Buf.data(), CopyLen)) {
            for (uint8_t& B : Buf) {
                if (B >= 'a' && B <= 'z') B = (uint8_t)(B - ('a' - 'A'));
            }
            UnicornMem::WriteGuestBytes(Uc, Dst.Buffer, Buf.data(), CopyLen);
        } else {
            CopyLen = 0;
        }
    } else {
        CopyLen = 0;
    }
    Dst.Length = CopyLen;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)DestinationString, &Dst, sizeof(Dst));
}

NTSTATUS h_RtlHashUnicodeString(
    PUNICODE_STRING String,
    BOOLEAN CaseInSensitive,
    ULONG HashAlgorithm,
    PULONG HashValue) {
    if (!String || !HashValue) return STATUS_INVALID_PARAMETER;
    if (HashAlgorithm != 0u && HashAlgorithm != 1u) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;
    UNICODE_STRING Us{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)String, &Us, sizeof(Us)))
        return STATUS_INVALID_PARAMETER;
    ULONG Hash = 0;
    const size_t NumChars = Us.Length / sizeof(wchar_t);
    if (NumChars > 0 && Us.Buffer) {
        std::vector<uint16_t> Chars(NumChars);
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Us.Buffer, Chars.data(), NumChars * sizeof(uint16_t)))
            return STATUS_INVALID_PARAMETER;
        for (uint16_t Ch : Chars) {
            uint16_t C = CaseInSensitive ? (uint16_t)towupper((wint_t)Ch) : Ch;
            Hash = Hash * 65599u + (ULONG)C;
        }
    }
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)HashValue, &Hash, sizeof(Hash));
    return STATUS_SUCCESS;
}

// ---------- Bitmap runs ----------

struct GuestRtlBitMap {
    ULONG SizeOfBitMap;
    ULONG Pad;
    uint64_t Buffer;
};

struct GuestRtlBitMapRun {
    ULONG StartingIndex;
    ULONG NumberOfBits;
};

static bool LoadBitMap(uc_engine* Uc, PVOID BitMapHeader, GuestRtlBitMap& OutHdr, std::vector<uint32_t>& OutWords) {
    OutWords.clear();
    if (!Uc || !BitMapHeader) return false;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)BitMapHeader, &OutHdr, sizeof(OutHdr))) return false;
    if (OutHdr.SizeOfBitMap == 0) return true;
    if (!OutHdr.Buffer) return false;
    ULONG WordCount = (OutHdr.SizeOfBitMap + 31u) >> 5;
    if (WordCount > (1u << 20)) return false;
    OutWords.resize(WordCount, 0u);
    return UnicornMem::ReadGuestBytes(Uc, OutHdr.Buffer, OutWords.data(), (size_t)WordCount * sizeof(uint32_t));
}

static inline bool BmTest(const std::vector<uint32_t>& Words, ULONG Idx) {
    return ((Words[Idx >> 5] >> (Idx & 31u)) & 1u) != 0;
}

ULONG h_RtlFindClearRuns(PVOID BitMapHeader, PVOID RunArray, ULONG SizeOfRunArray, BOOLEAN LocateLongestRuns) {
    uc_engine* Uc = CurrentUc();
    GuestRtlBitMap Hdr{};
    std::vector<uint32_t> Words;
    if (!LoadBitMap(Uc, BitMapHeader, Hdr, Words) || !RunArray || SizeOfRunArray == 0)
        return 0u;
    std::vector<GuestRtlBitMapRun> Runs;
    ULONG I = 0;
    while (I < Hdr.SizeOfBitMap) {
        while (I < Hdr.SizeOfBitMap && BmTest(Words, I)) ++I;
        if (I >= Hdr.SizeOfBitMap) break;
        ULONG Start = I;
        while (I < Hdr.SizeOfBitMap && !BmTest(Words, I)) ++I;
        Runs.push_back({ Start, I - Start });
    }
    if (LocateLongestRuns) {
        std::sort(Runs.begin(), Runs.end(), [](const auto& A, const auto& B) {
            if (A.NumberOfBits != B.NumberOfBits) return A.NumberOfBits > B.NumberOfBits;
            return A.StartingIndex < B.StartingIndex;
        });
    }
    ULONG Count = (ULONG)(std::min)((size_t)SizeOfRunArray, Runs.size());
    if (Count > 0) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)RunArray, Runs.data(), (size_t)Count * sizeof(GuestRtlBitMapRun));
    }
    return Count;
}

ULONG h_RtlFindLastBackwardRunClear(PVOID BitMapHeader, ULONG FromIndex, PULONG StartingRunIndex) {
    uc_engine* Uc = CurrentUc();
    ULONG OutStart = 0;
    ULONG Len = 0;
    GuestRtlBitMap Hdr{};
    std::vector<uint32_t> Words;
    if (LoadBitMap(Uc, BitMapHeader, Hdr, Words) && Hdr.SizeOfBitMap > 0) {
        ULONG Idx = (FromIndex >= Hdr.SizeOfBitMap) ? (Hdr.SizeOfBitMap - 1u) : FromIndex;
        while (true) {
            if (!BmTest(Words, Idx)) break;
            if (Idx == 0) { Idx = Hdr.SizeOfBitMap; break; }
            --Idx;
        }
        if (Idx < Hdr.SizeOfBitMap) {
            ULONG End = Idx;
            ULONG Start = End;
            while (Start > 0 && !BmTest(Words, Start - 1u)) --Start;
            OutStart = Start;
            Len = (End - Start) + 1u;
        }
    }
    if (StartingRunIndex && Uc)
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)StartingRunIndex, &OutStart, sizeof(OutStart));
    return Len;
}

ULONG h_RtlFindNextForwardRunClear(PVOID BitMapHeader, ULONG FromIndex, PULONG StartingRunIndex) {
    uc_engine* Uc = CurrentUc();
    ULONG OutStart = 0;
    ULONG Len = 0;
    GuestRtlBitMap Hdr{};
    std::vector<uint32_t> Words;
    if (LoadBitMap(Uc, BitMapHeader, Hdr, Words) && FromIndex < Hdr.SizeOfBitMap) {
        OutStart = Hdr.SizeOfBitMap;
        ULONG I = FromIndex;
        while (I < Hdr.SizeOfBitMap && BmTest(Words, I)) ++I;
        if (I < Hdr.SizeOfBitMap) {
            OutStart = I;
            while (I < Hdr.SizeOfBitMap && !BmTest(Words, I)) ++I;
            Len = I - OutStart;
        }
    }
    if (StartingRunIndex && Uc)
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)StartingRunIndex, &OutStart, sizeof(OutStart));
    return Len;
}

// ---------- CM / IO Memory & Port Resource Decode / Encode ----------
#pragma pack(push, 4)
struct GuestCmPartialResourceDesc {
    uint8_t Type;
    uint8_t ShareDisposition;
    uint16_t Flags;
    uint64_t Start;
    uint32_t Length;
    uint32_t Extra;
};
static_assert(sizeof(GuestCmPartialResourceDesc) == 20, "CM_PARTIAL_RESOURCE_DESCRIPTOR must be 20 bytes");

struct GuestIoResourceDesc {
    uint8_t Option;
    uint8_t Type;
    uint8_t ShareDisposition;
    uint8_t Spare1;
    uint16_t Flags;
    uint16_t Spare2;
    uint32_t Length;
    uint32_t Alignment;
    uint64_t MinimumAddress;
    uint64_t MaximumAddress;
};
static_assert(sizeof(GuestIoResourceDesc) == 32, "IO_RESOURCE_DESCRIPTOR must be 32 bytes");
#pragma pack(pop)

constexpr uint8_t kCmResTypePort = 1u;
constexpr uint8_t kCmResTypeMemory = 3u;
constexpr uint8_t kCmResTypeMemoryLarge = 7u;
constexpr uint16_t kCmMemLarge40 = 0x0200u;
constexpr uint16_t kCmMemLarge48 = 0x0400u;
constexpr uint16_t kCmMemLarge64 = 0x0800u;

ULONGLONG DecodeMemIoLength(uint8_t Type, uint16_t Flags, uint32_t RawLen) {
    if (Type == kCmResTypeMemoryLarge) {
        if (Flags & kCmMemLarge40) return (ULONGLONG)RawLen << 8;
        if (Flags & kCmMemLarge48) return (ULONGLONG)RawLen << 16;
        if (Flags & kCmMemLarge64) return (ULONGLONG)RawLen << 32;
    }
    return (ULONGLONG)RawLen;
}

NTSTATUS EncodeMemIoLength(ULONGLONG Len, uint8_t& InOutType, uint16_t& InOutFlags, uint32_t& OutRawLen) {
    InOutFlags &= (uint16_t)~(kCmMemLarge40 | kCmMemLarge48 | kCmMemLarge64);
    if (InOutType == kCmResTypePort) {
        if (Len > 0xFFFFFFFFULL) return STATUS_INVALID_PARAMETER;
        OutRawLen = (uint32_t)Len;
        return STATUS_SUCCESS;
    }
    if (Len <= 0xFFFFFFFFULL) {
        InOutType = kCmResTypeMemory;
        OutRawLen = (uint32_t)Len;
        return STATUS_SUCCESS;
    }
    if ((Len & 0xFFULL) == 0 && (Len >> 8) <= 0xFFFFFFFFULL) {
        InOutType = kCmResTypeMemoryLarge;
        InOutFlags |= kCmMemLarge40;
        OutRawLen = (uint32_t)(Len >> 8);
        return STATUS_SUCCESS;
    }
    if ((Len & 0xFFFFULL) == 0 && (Len >> 16) <= 0xFFFFFFFFULL) {
        InOutType = kCmResTypeMemoryLarge;
        InOutFlags |= kCmMemLarge48;
        OutRawLen = (uint32_t)(Len >> 16);
        return STATUS_SUCCESS;
    }
    if ((Len & 0xFFFFFFFFULL) == 0 && (Len >> 32) <= 0xFFFFFFFFULL) {
        InOutType = kCmResTypeMemoryLarge;
        InOutFlags |= kCmMemLarge64;
        OutRawLen = (uint32_t)(Len >> 32);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

ULONGLONG h_RtlCmDecodeMemIoResource(PVOID Descriptor, PULONGLONG Start) {
    uc_engine* Uc = CurrentUc();
    GuestCmPartialResourceDesc D{};
    if (!Uc || !Descriptor || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D)))
        return 0;
    if (Start) UnicornMem::WriteGuestBytes(Uc, (uint64_t)Start, &D.Start, sizeof(D.Start));
    return DecodeMemIoLength(D.Type, D.Flags, D.Length);
}

NTSTATUS h_RtlCmEncodeMemIoResource(PVOID Descriptor, UCHAR Type, ULONGLONG Length, ULONGLONG Start) {
    uc_engine* Uc = CurrentUc();
    GuestCmPartialResourceDesc D{};
    if (!Uc || !Descriptor || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D)))
        return STATUS_INVALID_PARAMETER;
    if (Type != kCmResTypePort && Type != kCmResTypeMemory && Type != kCmResTypeMemoryLarge)
        return STATUS_INVALID_PARAMETER;
    uint8_t EncType = Type;
    uint16_t Flags = D.Flags;
    uint32_t RawLen = 0;
    NTSTATUS St = EncodeMemIoLength(Length, EncType, Flags, RawLen);
    if (St < 0) return St;
    D.Type = EncType;
    D.Flags = Flags;
    D.Start = Start;
    D.Length = RawLen;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

ULONGLONG h_RtlIoDecodeMemIoResource(PVOID Descriptor, PULONGLONG Alignment, PULONGLONG MinimumAddress, PULONGLONG MaximumAddress) {
    uc_engine* Uc = CurrentUc();
    GuestIoResourceDesc D{};
    if (!Uc || !Descriptor || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D)))
        return 0;
    ULONGLONG Align = (ULONGLONG)D.Alignment;
    if (Alignment) UnicornMem::WriteGuestBytes(Uc, (uint64_t)Alignment, &Align, sizeof(Align));
    if (MinimumAddress) UnicornMem::WriteGuestBytes(Uc, (uint64_t)MinimumAddress, &D.MinimumAddress, sizeof(D.MinimumAddress));
    if (MaximumAddress) UnicornMem::WriteGuestBytes(Uc, (uint64_t)MaximumAddress, &D.MaximumAddress, sizeof(D.MaximumAddress));
    return DecodeMemIoLength(D.Type, D.Flags, D.Length);
}

NTSTATUS h_RtlIoEncodeMemIoResource(PVOID Descriptor, UCHAR Type, ULONGLONG Length, ULONGLONG Alignment, ULONGLONG MinimumAddress, ULONGLONG MaximumAddress) {
    uc_engine* Uc = CurrentUc();
    GuestIoResourceDesc D{};
    if (!Uc || !Descriptor || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D)))
        return STATUS_INVALID_PARAMETER;
    if (Type != kCmResTypePort && Type != kCmResTypeMemory && Type != kCmResTypeMemoryLarge)
        return STATUS_INVALID_PARAMETER;
    if (Alignment > 0xFFFFFFFFULL) return STATUS_INVALID_PARAMETER;
    uint8_t EncType = Type;
    uint16_t Flags = D.Flags;
    uint32_t RawLen = 0;
    NTSTATUS St = EncodeMemIoLength(Length, EncType, Flags, RawLen);
    if (St < 0) return St;
    D.Type = EncType;
    D.Flags = Flags;
    D.Length = RawLen;
    D.Alignment = (uint32_t)Alignment;
    D.MinimumAddress = MinimumAddress;
    D.MaximumAddress = MaximumAddress;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Descriptor, &D, sizeof(D))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Splay Links & Generic Table (exact x64 WDK layouts) ----------
#pragma pack(push, 8)
struct GuestSplayLinks {
    uint64_t Parent;
    uint64_t LeftChild;
    uint64_t RightChild;
};
static_assert(sizeof(GuestSplayLinks) == 0x18, "RTL_SPLAY_LINKS must be 0x18 bytes");

struct GuestGenericTable {
    uint64_t TableRoot;
    uint64_t InsertOrderListFlink;
    uint64_t InsertOrderListBlink;
    uint64_t OrderedPointer;
    ULONG WhichOrderedElement;
    ULONG NumberGenericTableElements;
    uint64_t CompareRoutine;
    uint64_t AllocateRoutine;
    uint64_t FreeRoutine;
    uint64_t TableContext;
};
static_assert(sizeof(GuestGenericTable) == 0x48, "RTL_GENERIC_TABLE must be 0x48 bytes");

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
    GuestBalancedLinks BalancedRoot;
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
constexpr int kMaxTreeSteps = 1024;

static bool ReadSplay(uc_engine* Uc, uint64_t Va, GuestSplayLinks& Out) {
    return Va && UnicornMem::ReadGuestBytes(Uc, Va, &Out, sizeof(Out));
}

static bool ReadBalanced(uc_engine* Uc, uint64_t Va, GuestBalancedLinks& Out) {
    return Va && UnicornMem::ReadGuestBytes(Uc, Va, &Out, sizeof(Out));
}

PVOID h_RtlSubtreePredecessor(PVOID Links) {
    uc_engine* Uc = CurrentUc();
    GuestSplayLinks L{};
    if (!ReadSplay(Uc, (uint64_t)Links, L) || !L.LeftChild) return nullptr;
    uint64_t Cur = L.LeftChild;
    for (int I = 0; I < kMaxTreeSteps; ++I) {
        GuestSplayLinks C{};
        if (!ReadSplay(Uc, Cur, C)) return nullptr;
        if (!C.RightChild) return (PVOID)Cur;
        Cur = C.RightChild;
    }
    return nullptr;
}

PVOID h_RtlSubtreeSuccessor(PVOID Links) {
    uc_engine* Uc = CurrentUc();
    GuestSplayLinks L{};
    if (!ReadSplay(Uc, (uint64_t)Links, L) || !L.RightChild) return nullptr;
    uint64_t Cur = L.RightChild;
    for (int I = 0; I < kMaxTreeSteps; ++I) {
        GuestSplayLinks C{};
        if (!ReadSplay(Uc, Cur, C)) return nullptr;
        if (!C.LeftChild) return (PVOID)Cur;
        Cur = C.LeftChild;
    }
    return nullptr;
}

PVOID h_RtlRealPredecessor(PVOID Links) {
    if (PVOID Sub = h_RtlSubtreePredecessor(Links)) return Sub;
    uc_engine* Uc = CurrentUc();
    uint64_t Cur = (uint64_t)Links;
    for (int I = 0; I < kMaxTreeSteps; ++I) {
        GuestSplayLinks C{}, P{};
        if (!ReadSplay(Uc, Cur, C) || !C.Parent || C.Parent == Cur) return nullptr;
        if (!ReadSplay(Uc, C.Parent, P)) return nullptr;
        if (P.RightChild == Cur) return (PVOID)C.Parent;
        Cur = C.Parent;
    }
    return nullptr;
}

PVOID h_RtlRealSuccessor(PVOID Links) {
    if (PVOID Sub = h_RtlSubtreeSuccessor(Links)) return Sub;
    uc_engine* Uc = CurrentUc();
    uint64_t Cur = (uint64_t)Links;
    for (int I = 0; I < kMaxTreeSteps; ++I) {
        GuestSplayLinks C{}, P{};
        if (!ReadSplay(Uc, Cur, C) || !C.Parent || C.Parent == Cur) return nullptr;
        if (!ReadSplay(Uc, C.Parent, P)) return nullptr;
        if (P.LeftChild == Cur) return (PVOID)C.Parent;
        Cur = C.Parent;
    }
    return nullptr;
}

void h_RtlInitializeGenericTable(PVOID Table, PVOID CompareRoutine, PVOID AllocateRoutine, PVOID FreeRoutine, PVOID TableContext) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !Table) return;
    GuestGenericTable T{};
    uint64_t ListHeadVa = (uint64_t)Table + offsetof(GuestGenericTable, InsertOrderListFlink);
    T.InsertOrderListFlink = ListHeadVa;
    T.InsertOrderListBlink = ListHeadVa;
    T.CompareRoutine = (uint64_t)CompareRoutine;
    T.AllocateRoutine = (uint64_t)AllocateRoutine;
    T.FreeRoutine = (uint64_t)FreeRoutine;
    T.TableContext = (uint64_t)TableContext;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T));
}

BOOLEAN h_RtlIsGenericTableEmpty(PVOID Table) {
    uc_engine* Uc = CurrentUc();
    GuestGenericTable T{};
    if (!Uc || !Table || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T)))
        return TRUE;
    return (T.TableRoot == 0 || T.NumberGenericTableElements == 0) ? TRUE : FALSE;
}

static void CollectSplayInOrder(uc_engine* Uc, uint64_t NodeVa, std::vector<uint64_t>& Out, int Depth = 0) {
    if (!NodeVa || Depth > kMaxTreeSteps) return;
    GuestSplayLinks L{};
    if (!ReadSplay(Uc, NodeVa, L)) return;
    CollectSplayInOrder(Uc, L.LeftChild, Out, Depth + 1);
    Out.push_back(NodeVa);
    CollectSplayInOrder(Uc, L.RightChild, Out, Depth + 1);
}

PVOID h_RtlEnumerateGenericTableWithoutSplaying(PVOID Table, PVOID* RestartKey) {
    uc_engine* Uc = CurrentUc();
    GuestGenericTable T{};
    uint64_t Rk = 0;
    if (!Uc || !Table || !RestartKey) return nullptr;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T)) ||
        !UnicornMem::ReadGuestBytes(Uc, (uint64_t)RestartKey, &Rk, sizeof(Rk)))
        return nullptr;
    std::vector<uint64_t> Nodes;
    CollectSplayInOrder(Uc, T.TableRoot, Nodes);
    if (Nodes.empty()) {
        Rk = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &Rk, sizeof(Rk));
        return nullptr;
    }
    uint64_t Next = 0;
    if (Rk == 0) {
        Next = Nodes[0];
    } else {
        for (size_t I = 0; I < Nodes.size(); ++I) {
            if (Nodes[I] == Rk && I + 1 < Nodes.size()) {
                Next = Nodes[I + 1];
                break;
            }
        }
    }
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &Next, sizeof(Next));
    // RTL_TABLE_ELEMENT_HEADER = RTL_SPLAY_LINKS (0x18) + LIST_ENTRY (0x10) = 0x28
    return Next ? (PVOID)(Next + 0x28u) : nullptr;
}

static int AvlCompare(uint64_t TableUc, uint64_t CompareFn, uint64_t FirstDataUc, uint64_t SecondDataUc) {
    uint64_t Ret = 2; // GenericEqual
    UnicornEmu::InvokeGuestFunction(CompareFn, TableUc, FirstDataUc, SecondDataUc, 0, 3, &Ret, 0);
    uint32_t R = (uint32_t)Ret;
    if (R == 0) return -1;
    if (R == 1) return 1;
    return 0;
}

static void AvlCollectInOrder(uc_engine* Uc, uint64_t NodeUc, std::vector<uint64_t>& OutNodes, int Depth = 0) {
    if (!NodeUc || Depth > kMaxTreeSteps) return;
    GuestBalancedLinks H{};
    if (!ReadBalanced(Uc, NodeUc, H)) return;
    AvlCollectInOrder(Uc, H.LeftChild, OutNodes, Depth + 1);
    OutNodes.push_back(NodeUc);
    AvlCollectInOrder(Uc, H.RightChild, OutNodes, Depth + 1);
}

static int AvlHeight(uc_engine* Uc, uint64_t NodeUc, int Depth = 0) {
    if (!NodeUc || Depth > kMaxTreeSteps) return 0;
    GuestBalancedLinks H{};
    if (!ReadBalanced(Uc, NodeUc, H)) return 0;
    return 1 + (std::max)(AvlHeight(Uc, H.LeftChild, Depth + 1), AvlHeight(Uc, H.RightChild, Depth + 1));
}

static void AvlUpdateBal(uc_engine* Uc, uint64_t NodeUc) {
    GuestBalancedLinks H{};
    if (!ReadBalanced(Uc, NodeUc, H)) return;
    int Diff = AvlHeight(Uc, H.RightChild) - AvlHeight(Uc, H.LeftChild);
    H.Balance = (signed char)std::clamp(Diff, -1, 1);
    UnicornMem::WriteGuestBytes(Uc, NodeUc, &H, sizeof(H));
}

static uint64_t AvlRotL(uc_engine* Uc, uint64_t XUc) {
    GuestBalancedLinks X{}, Y{};
    if (!ReadBalanced(Uc, XUc, X) || !ReadBalanced(Uc, X.RightChild, Y)) return XUc;
    uint64_t YUc = X.RightChild;
    uint64_t B = Y.LeftChild;
    Y.LeftChild = XUc;
    Y.Parent = X.Parent;
    X.RightChild = B;
    X.Parent = YUc;
    UnicornMem::WriteGuestBytes(Uc, XUc, &X, sizeof(X));
    UnicornMem::WriteGuestBytes(Uc, YUc, &Y, sizeof(Y));
    if (B) {
        GuestBalancedLinks BH{};
        if (ReadBalanced(Uc, B, BH)) { BH.Parent = XUc; UnicornMem::WriteGuestBytes(Uc, B, &BH, sizeof(BH)); }
    }
    AvlUpdateBal(Uc, XUc);
    AvlUpdateBal(Uc, YUc);
    return YUc;
}

static uint64_t AvlRotR(uc_engine* Uc, uint64_t YUc) {
    GuestBalancedLinks Y{}, X{};
    if (!ReadBalanced(Uc, YUc, Y) || !ReadBalanced(Uc, Y.LeftChild, X)) return YUc;
    uint64_t XUc = Y.LeftChild;
    uint64_t B = X.RightChild;
    X.RightChild = YUc;
    X.Parent = Y.Parent;
    Y.LeftChild = B;
    Y.Parent = XUc;
    UnicornMem::WriteGuestBytes(Uc, YUc, &Y, sizeof(Y));
    UnicornMem::WriteGuestBytes(Uc, XUc, &X, sizeof(X));
    if (B) {
        GuestBalancedLinks BH{};
        if (ReadBalanced(Uc, B, BH)) { BH.Parent = YUc; UnicornMem::WriteGuestBytes(Uc, B, &BH, sizeof(BH)); }
    }
    AvlUpdateBal(Uc, YUc);
    AvlUpdateBal(Uc, XUc);
    return XUc;
}

static uint64_t AvlRebalance(uc_engine* Uc, uint64_t NodeUc) {
    GuestBalancedLinks N{};
    if (!ReadBalanced(Uc, NodeUc, N)) return NodeUc;
    int Bf = AvlHeight(Uc, N.RightChild) - AvlHeight(Uc, N.LeftChild);
    if (Bf > 1) {
        GuestBalancedLinks R{};
        if (ReadBalanced(Uc, N.RightChild, R) && AvlHeight(Uc, R.LeftChild) > AvlHeight(Uc, R.RightChild)) {
            N.RightChild = AvlRotR(Uc, N.RightChild);
            UnicornMem::WriteGuestBytes(Uc, NodeUc, &N, sizeof(N));
        }
        return AvlRotL(Uc, NodeUc);
    }
    if (Bf < -1) {
        GuestBalancedLinks L{};
        if (ReadBalanced(Uc, N.LeftChild, L) && AvlHeight(Uc, L.RightChild) > AvlHeight(Uc, L.LeftChild)) {
            N.LeftChild = AvlRotL(Uc, N.LeftChild);
            UnicornMem::WriteGuestBytes(Uc, NodeUc, &N, sizeof(N));
        }
        return AvlRotR(Uc, NodeUc);
    }
    AvlUpdateBal(Uc, NodeUc);
    return NodeUc;
}

static uint64_t AvlInsertNode(uc_engine* Uc, uint64_t TableUc, uint64_t CompareFn, uint64_t CurUc, uint64_t NewNodeUc, uint64_t ParentUc, int Depth = 0) {
    if (Depth > kMaxTreeSteps) return CurUc;
    if (!CurUc) {
        GuestBalancedLinks NH{};
        NH.Parent = ParentUc;
        UnicornMem::WriteGuestBytes(Uc, NewNodeUc, &NH, sizeof(NH));
        return NewNodeUc;
    }
    int Cmp = AvlCompare(TableUc, CompareFn, NewNodeUc + kAvlHdrBytes, CurUc + kAvlHdrBytes);
    GuestBalancedLinks Cur{};
    if (!ReadBalanced(Uc, CurUc, Cur)) return CurUc;
    if (Cmp < 0) Cur.LeftChild = AvlInsertNode(Uc, TableUc, CompareFn, Cur.LeftChild, NewNodeUc, CurUc, Depth + 1);
    else Cur.RightChild = AvlInsertNode(Uc, TableUc, CompareFn, Cur.RightChild, NewNodeUc, CurUc, Depth + 1);
    UnicornMem::WriteGuestBytes(Uc, CurUc, &Cur, sizeof(Cur));
    uint64_t Root = AvlRebalance(Uc, CurUc);
    GuestBalancedLinks RH{};
    if (ReadBalanced(Uc, Root, RH)) { RH.Parent = ParentUc; UnicornMem::WriteGuestBytes(Uc, Root, &RH, sizeof(RH)); }
    return Root;
}

static uint32_t AvlSearchFull(uc_engine* Uc, uint64_t TableUc, const GuestAvlTable& T, uint64_t BufferUc, uint64_t& OutNodeOrParent) {
    // TABLE_SEARCH_RESULT: EmptyTree=0, FoundNode=1, InsertAsLeft=2, InsertAsRight=3
    OutNodeOrParent = 0;
    uint64_t Cur = T.BalancedRoot.RightChild;
    if (!Cur) return 0u;
    for (int I = 0; I < kMaxTreeSteps && Cur; ++I) {
        int Cmp = AvlCompare(TableUc, T.CompareRoutine, BufferUc, Cur + kAvlHdrBytes);
        if (Cmp == 0) { OutNodeOrParent = Cur; return 1u; }
        GuestBalancedLinks H{};
        if (!ReadBalanced(Uc, Cur, H)) break;
        if (Cmp < 0) {
            if (!H.LeftChild) { OutNodeOrParent = Cur; return 2u; }
            Cur = H.LeftChild;
        } else {
            if (!H.RightChild) { OutNodeOrParent = Cur; return 3u; }
            Cur = H.RightChild;
        }
    }
    return 0u;
}

PVOID h_RtlLookupElementGenericTableFullAvl(PVOID Table, PVOID Buffer, PVOID* NodeOrParent, PULONG SearchResult) {
    uc_engine* Uc = CurrentUc();
    GuestAvlTable T{};
    if (!Uc || !Table || !Buffer || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T))) {
        if (SearchResult && Uc) { ULONG Z = 0; UnicornMem::WriteGuestBytes(Uc, (uint64_t)SearchResult, &Z, sizeof(Z)); }
        return nullptr;
    }
    uint64_t Nop = 0;
    uint32_t Res = T.CompareRoutine ? AvlSearchFull(Uc, (uint64_t)Table, T, (uint64_t)Buffer, Nop) : 0u;
    if (NodeOrParent) UnicornMem::WriteGuestBytes(Uc, (uint64_t)NodeOrParent, &Nop, sizeof(Nop));
    if (SearchResult) UnicornMem::WriteGuestBytes(Uc, (uint64_t)SearchResult, &Res, sizeof(Res));
    return (Res == 1u && Nop) ? (PVOID)(Nop + kAvlHdrBytes) : nullptr;
}

PVOID h_RtlInsertElementGenericTableFullAvl(PVOID Table, PVOID Buffer, ULONG BufferSize, PBOOLEAN NewElement, PVOID NodeOrParent, ULONG SearchResult) {
    (void)NodeOrParent;
    uc_engine* Uc = CurrentUc();
    if (NewElement && Uc) { BOOLEAN F = FALSE; UnicornMem::WriteGuestBytes(Uc, (uint64_t)NewElement, &F, sizeof(F)); }
    GuestAvlTable T{};
    if (!Uc || !Table || !Buffer || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T)))
        return nullptr;
    if (SearchResult == 1u && NodeOrParent) {
        return (PVOID)((uint64_t)NodeOrParent + kAvlHdrBytes);
    }
    if (!T.CompareRoutine || !T.AllocateRoutine) return nullptr;
    uint64_t TableUc = (uint64_t)Table;
    uint64_t Nop = 0;
    uint32_t Res = AvlSearchFull(Uc, TableUc, T, (uint64_t)Buffer, Nop);
    if (Res == 1u && Nop) return (PVOID)(Nop + kAvlHdrBytes);
    if ((uint64_t)BufferSize > 0xFFFFFFFFULL - kAvlHdrBytes) return nullptr;

    uint64_t NodeUc = 0;
    if (!UnicornEmu::InvokeGuestFunction(T.AllocateRoutine, TableUc, (uint64_t)(kAvlHdrBytes + BufferSize), 0, 0, 2, &NodeUc, 0) || !NodeUc)
        return nullptr;
    GuestBalancedLinks ZeroHdr{};
    UnicornMem::WriteGuestBytes(Uc, NodeUc, &ZeroHdr, sizeof(ZeroHdr));
    if (BufferSize > 0) {
        std::vector<uint8_t> Data(BufferSize);
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buffer, Data.data(), BufferSize))
            UnicornMem::WriteGuestBytes(Uc, NodeUc + kAvlHdrBytes, Data.data(), BufferSize);
    }
    // Re-read table header after guest callbacks, then insert and rebalance.
    UnicornMem::ReadGuestBytes(Uc, TableUc, &T, sizeof(T));
    T.BalancedRoot.RightChild = AvlInsertNode(Uc, TableUc, T.CompareRoutine, T.BalancedRoot.RightChild, NodeUc, TableUc);
    T.NumberGenericTableElements++;
    T.DepthOfTree = (ULONG)AvlHeight(Uc, T.BalancedRoot.RightChild);
    UnicornMem::WriteGuestBytes(Uc, TableUc, &T, sizeof(T));
    if (NewElement) { BOOLEAN Tr = TRUE; UnicornMem::WriteGuestBytes(Uc, (uint64_t)NewElement, &Tr, sizeof(Tr)); }
    return (PVOID)(NodeUc + kAvlHdrBytes);
}

PVOID h_RtlLookupFirstMatchingElementGenericTableAvl(PVOID Table, PVOID Buffer, PVOID* RestartKey) {
    uc_engine* Uc = CurrentUc();
    GuestAvlTable T{};
    if (!Uc || !Table || !Buffer || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T)) || !T.CompareRoutine)
        return nullptr;
    std::vector<uint64_t> Nodes;
    AvlCollectInOrder(Uc, T.BalancedRoot.RightChild, Nodes);
    for (uint64_t N : Nodes) {
        if (AvlCompare((uint64_t)Table, T.CompareRoutine, (uint64_t)Buffer, N + kAvlHdrBytes) == 0) {
            if (RestartKey) UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &N, sizeof(N));
            return (PVOID)(N + kAvlHdrBytes);
        }
    }
    if (RestartKey) { uint64_t Z = 0; UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &Z, sizeof(Z)); }
    return nullptr;
}

PVOID h_RtlEnumerateGenericTableLikeADirectory(
    PVOID Table,
    PVOID MatchFunction,
    PVOID MatchData,
    ULONG NextFlag,
    PVOID* RestartKey,
    PULONG DeleteCount,
    PVOID Buffer) {
    (void)MatchFunction;
    (void)MatchData;
    uc_engine* Uc = CurrentUc();
    GuestAvlTable T{};
    if (!Uc || !Table || !RestartKey || !DeleteCount ||
        !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Table, &T, sizeof(T)))
        return nullptr;
    uint64_t Rk = 0;
    ULONG SavedDel = 0;
    UnicornMem::ReadGuestBytes(Uc, (uint64_t)RestartKey, &Rk, sizeof(Rk));
    UnicornMem::ReadGuestBytes(Uc, (uint64_t)DeleteCount, &SavedDel, sizeof(SavedDel));
    std::vector<uint64_t> Nodes;
    AvlCollectInOrder(Uc, T.BalancedRoot.RightChild, Nodes);
    if (Nodes.empty()) {
        Rk = 0;
        SavedDel = T.DeleteCount;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &Rk, sizeof(Rk));
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)DeleteCount, &SavedDel, sizeof(SavedDel));
        return nullptr;
    }
    uint64_t Found = 0;
    if (Rk == 0 && !Buffer) {
        Found = Nodes[0];
    } else if (Rk == 0 && Buffer && T.CompareRoutine) {
        for (uint64_t N : Nodes) {
            int Cmp = AvlCompare((uint64_t)Table, T.CompareRoutine, N + kAvlHdrBytes, (uint64_t)Buffer);
            if (Cmp >= 0) { Found = N; break; }
        }
    } else {
        for (size_t I = 0; I < Nodes.size(); ++I) {
            if (Nodes[I] == Rk) {
                size_t Pick = NextFlag ? (I + 1) : I;
                if (Pick < Nodes.size()) Found = Nodes[Pick];
                break;
            }
        }
        if (!Found && SavedDel != T.DeleteCount && Buffer && T.CompareRoutine) {
            for (uint64_t N : Nodes) {
                int Cmp = AvlCompare((uint64_t)Table, T.CompareRoutine, N + kAvlHdrBytes, (uint64_t)Buffer);
                if (NextFlag ? (Cmp > 0) : (Cmp >= 0)) { Found = N; break; }
            }
        }
    }
    SavedDel = T.DeleteCount;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)RestartKey, &Found, sizeof(Found));
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)DeleteCount, &SavedDel, sizeof(SavedDel));
    return Found ? (PVOID)(Found + kAvlHdrBytes) : nullptr;
}

PVOID h_RtlImageDirectoryEntryToData(PVOID Base, BOOLEAN MappedAsImage, USHORT DirectoryEntry, PULONG Size) {
    auto* HostSize = Size ? UcPtr(Size) : nullptr;
    if (HostSize) *HostSize = 0;
    if (!Base) return nullptr;

    const auto* HostBase = (const uint8_t*)UcPtr((uint8_t*)Base);
    if (!HostBase) return nullptr;

    const auto* Dos = (const IMAGE_DOS_HEADER*)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew <= 0 || Dos->e_lfanew > 0x100000)
        return nullptr;

    const uint8_t* NtRaw = HostBase + Dos->e_lfanew;
    if (*(const uint32_t*)NtRaw != IMAGE_NT_SIGNATURE)
        return nullptr;

    const auto* FileHdr = (const IMAGE_FILE_HEADER*)(NtRaw + 4);
    const uint8_t* OptRaw = NtRaw + 4 + sizeof(IMAGE_FILE_HEADER);
    const uint16_t Magic = *(const uint16_t*)OptRaw;
    uint32_t NumDirs = 0;
    const IMAGE_DATA_DIRECTORY* Dirs = nullptr;
    if (Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const auto* Opt64 = (const IMAGE_OPTIONAL_HEADER64*)OptRaw;
        NumDirs = Opt64->NumberOfRvaAndSizes;
        Dirs = Opt64->DataDirectory;
    } else if (Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const auto* Opt32 = (const IMAGE_OPTIONAL_HEADER32*)OptRaw;
        NumDirs = Opt32->NumberOfRvaAndSizes;
        Dirs = Opt32->DataDirectory;
    } else {
        return nullptr;
    }

    if (DirectoryEntry >= NumDirs)
        return nullptr;
    const uint32_t DirRva = Dirs[DirectoryEntry].VirtualAddress;
    const uint32_t DirSize = Dirs[DirectoryEntry].Size;
    if (DirRva == 0 || DirSize == 0)
        return nullptr;

    if (HostSize) *HostSize = DirSize;
    if (MappedAsImage) {
        return (PVOID)((uint64_t)(uintptr_t)Base + DirRva);
    }

    const auto* Sec = (const IMAGE_SECTION_HEADER*)(OptRaw + FileHdr->SizeOfOptionalHeader);
    for (uint16_t I = 0; I < FileHdr->NumberOfSections; ++I) {
        const uint32_t Va = Sec[I].VirtualAddress;
        const uint32_t Span = (Sec[I].SizeOfRawData > Sec[I].Misc.VirtualSize)
            ? Sec[I].SizeOfRawData
            : Sec[I].Misc.VirtualSize;
        if (DirRva >= Va && DirRva < Va + Span) {
            const uint32_t Delta = DirRva - Va;
            if (Delta >= Sec[I].SizeOfRawData)
                return nullptr;
            const uint32_t FileOff = Sec[I].PointerToRawData + Delta;
            return (PVOID)((uint64_t)(uintptr_t)Base + FileOff);
        }
    }
    return nullptr;
}

} // namespace

namespace RtlGenericExt {

void RegisterExports() {
    Provider::AddFuncImpl("RtlIsNtDdiVersionAvailable", h_RtlIsNtDdiVersionAvailable);
    Provider::AddFuncImpl("RtlIsServicePackVersionInstalled", h_RtlIsServicePackVersionInstalled);
    Provider::AddFuncImpl("RtlUpperChar", h_RtlUpperChar);
    Provider::AddFuncImpl("RtlUpperString", h_RtlUpperString);
    Provider::AddFuncImpl("RtlHashUnicodeString", h_RtlHashUnicodeString);

    Provider::AddFuncImpl("RtlFindClearRuns", h_RtlFindClearRuns);
    Provider::AddFuncImpl("RtlFindLastBackwardRunClear", h_RtlFindLastBackwardRunClear);
    Provider::AddFuncImpl("RtlFindNextForwardRunClear", h_RtlFindNextForwardRunClear);

    Provider::AddFuncImpl("RtlCmDecodeMemIoResource", h_RtlCmDecodeMemIoResource);
    Provider::AddFuncImpl("RtlCmEncodeMemIoResource", h_RtlCmEncodeMemIoResource);
    Provider::AddFuncImpl("RtlIoDecodeMemIoResource", h_RtlIoDecodeMemIoResource);
    Provider::AddFuncImpl("RtlIoEncodeMemIoResource", h_RtlIoEncodeMemIoResource);

    Provider::AddFuncImpl("RtlSubtreePredecessor", h_RtlSubtreePredecessor);
    Provider::AddFuncImpl("RtlSubtreeSuccessor", h_RtlSubtreeSuccessor);
    Provider::AddFuncImpl("RtlRealPredecessor", h_RtlRealPredecessor);
    Provider::AddFuncImpl("RtlRealSuccessor", h_RtlRealSuccessor);
    Provider::AddFuncImpl("RtlInitializeGenericTable", h_RtlInitializeGenericTable);
    Provider::AddFuncImpl("RtlIsGenericTableEmpty", h_RtlIsGenericTableEmpty);
    Provider::AddFuncImpl("RtlEnumerateGenericTableWithoutSplaying", h_RtlEnumerateGenericTableWithoutSplaying);
    Provider::AddFuncImpl("RtlLookupElementGenericTableFullAvl", h_RtlLookupElementGenericTableFullAvl);
    Provider::AddFuncImpl("RtlInsertElementGenericTableFullAvl", h_RtlInsertElementGenericTableFullAvl);
    Provider::AddFuncImpl("RtlLookupFirstMatchingElementGenericTableAvl", h_RtlLookupFirstMatchingElementGenericTableAvl);
    Provider::AddFuncImpl("RtlEnumerateGenericTableLikeADirectory", h_RtlEnumerateGenericTableLikeADirectory);
    Provider::AddFuncImpl("RtlImageDirectoryEntryToData", h_RtlImageDirectoryEntryToData);
}

void ResetAll() {}

} // namespace RtlGenericExt
