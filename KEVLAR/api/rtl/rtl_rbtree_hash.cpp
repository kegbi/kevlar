#include "include/common.h"
#include "api/rtl/rtl_rbtree_hash.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint32_t kMaxRbSteps = 256u;
constexpr uint32_t kMaxListWalk = 65536u;

constexpr uint32_t kHtBaseSize = 128u;
constexpr uint32_t kHtSlabShift = 7u;
constexpr uint32_t kHtMaxSize = 65536u;
constexpr uint32_t kHtFlagAllocated = 0x00000001u;

struct GuestRbNode {
    uint64_t Left;
    uint64_t Right;
    uint64_t ParentValue; // bit 0 = Red (1) / Black (0)
};
static_assert(sizeof(GuestRbNode) == 0x18, "RTL_BALANCED_NODE must be 0x18 bytes");

struct GuestRbTree {
    uint64_t Root;
    uint64_t Min; // bit 0 = Encoded flag (XOR-encoded pointers when 1)
};
static_assert(sizeof(GuestRbTree) == 0x10, "RTL_RB_TREE must be 0x10 bytes");

struct GuestListEntry {
    uint64_t Flink;
    uint64_t Blink;
};
static_assert(sizeof(GuestListEntry) == 0x10, "LIST_ENTRY must be 0x10 bytes");

struct GuestHashTable {
    uint32_t Flags;
    uint32_t Shift;
    uint32_t TableSize;
    uint32_t Pivot;
    uint32_t DivisorMask;
    uint32_t NumEntries;
    uint32_t NonEmptyBuckets;
    uint32_t NumEnumerators;
    uint64_t Directory;
};
static_assert(sizeof(GuestHashTable) == 0x28, "RTL_DYNAMIC_HASH_TABLE must be 0x28 bytes");

struct GuestHashEntry {
    GuestListEntry Linkage;
    uint64_t Signature;
};
static_assert(sizeof(GuestHashEntry) == 0x18, "RTL_DYNAMIC_HASH_TABLE_ENTRY must be 0x18 bytes");

struct GuestHashContext {
    uint64_t ChainHead;
    uint64_t PrevLinkage;
    uint64_t Signature;
};
static_assert(sizeof(GuestHashContext) == 0x18, "RTL_DYNAMIC_HASH_TABLE_CONTEXT must be 0x18 bytes");

struct GuestHashEnumerator {
    GuestHashEntry HashEntry;
    uint64_t ChainHead;
    uint32_t BucketIndex;
    uint32_t Pad;
};
static_assert(sizeof(GuestHashEnumerator) == 0x28, "RTL_DYNAMIC_HASH_TABLE_ENUMERATOR must be 0x28 bytes");

// Leaf mutex: never held across AllocatePoolWithTag, FreePool, or PoolLock.
std::mutex gHashMu;
std::unordered_set<uint64_t> gActiveEnumNodes;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedPoolBase(uint64_t UcAddr) {
    if (!UcAddr) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(UcAddr);
    return (It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr);
}

bool IsActiveEnumNode(uint64_t NodeVa) {
    std::lock_guard<std::mutex> Guard(gHashMu);
    return gActiveEnumNodes.find(NodeVa) != gActiveEnumNodes.end();
}

void TrackEnumNode(uint64_t NodeVa) {
    std::lock_guard<std::mutex> Guard(gHashMu);
    gActiveEnumNodes.insert(NodeVa);
}

void UntrackEnumNode(uint64_t NodeVa) {
    std::lock_guard<std::mutex> Guard(gHashMu);
    gActiveEnumNodes.erase(NodeVa);
}

// ---------- Red-Black Tree helpers ----------

class RbTreeCtx {
public:
    uc_engine* Uc = nullptr;
    uint64_t TreeVa = 0;
    bool Encoded = false;
    uint64_t RootVa = 0;
    uint64_t MinVa = 0;

    static uint64_t DecodeRaw(uint64_t OwnerVa, uint64_t Raw, bool IsEncoded) {
        if (Raw == 0) return 0;
        return IsEncoded ? (Raw ^ OwnerVa) : Raw;
    }

    static uint64_t EncodeRaw(uint64_t OwnerVa, uint64_t Ptr, bool IsEncoded) {
        if (Ptr == 0) return 0;
        return IsEncoded ? (Ptr ^ OwnerVa) : Ptr;
    }

    bool Load() {
        GuestRbTree Raw{};
        if (!Uc || !TreeVa || !UnicornMem::ReadGuestBytes(Uc, TreeVa, &Raw, sizeof(Raw)))
            return false;
        Encoded = (Raw.Min & 1ULL) != 0;
        RootVa = DecodeRaw(TreeVa, Raw.Root, Encoded);
        MinVa = DecodeRaw(TreeVa, Raw.Min & ~1ULL, Encoded);
        return true;
    }

    bool Store() const {
        GuestRbTree Raw{};
        Raw.Root = EncodeRaw(TreeVa, RootVa, Encoded);
        uint64_t EncMin = EncodeRaw(TreeVa, MinVa, Encoded);
        Raw.Min = (EncMin & ~1ULL) | (Encoded ? 1ULL : 0ULL);
        return UnicornMem::WriteGuestBytes(Uc, TreeVa, &Raw, sizeof(Raw));
    }

    bool ReadNode(uint64_t NodeVa, GuestRbNode& Out) const {
        return NodeVa != 0 && UnicornMem::ReadGuestBytes(Uc, NodeVa, &Out, sizeof(Out));
    }

    bool WriteNode(uint64_t NodeVa, const GuestRbNode& In) const {
        return NodeVa != 0 && UnicornMem::WriteGuestBytes(Uc, NodeVa, &In, sizeof(In));
    }

    uint64_t GetLeft(uint64_t NodeVa) const {
        GuestRbNode N{};
        return ReadNode(NodeVa, N) ? DecodeRaw(NodeVa, N.Left, Encoded) : 0;
    }

    uint64_t GetRight(uint64_t NodeVa) const {
        GuestRbNode N{};
        return ReadNode(NodeVa, N) ? DecodeRaw(NodeVa, N.Right, Encoded) : 0;
    }

    uint64_t GetParent(uint64_t NodeVa) const {
        GuestRbNode N{};
        return ReadNode(NodeVa, N) ? DecodeRaw(NodeVa, N.ParentValue & ~3ULL, Encoded) : 0;
    }

    bool IsRed(uint64_t NodeVa) const {
        if (NodeVa == 0) return false;
        GuestRbNode N{};
        return ReadNode(NodeVa, N) && ((N.ParentValue & 1ULL) != 0);
    }

    void SetLeft(uint64_t NodeVa, uint64_t ChildVa) const {
        GuestRbNode N{};
        if (!ReadNode(NodeVa, N)) return;
        N.Left = EncodeRaw(NodeVa, ChildVa, Encoded);
        WriteNode(NodeVa, N);
    }

    void SetRight(uint64_t NodeVa, uint64_t ChildVa) const {
        GuestRbNode N{};
        if (!ReadNode(NodeVa, N)) return;
        N.Right = EncodeRaw(NodeVa, ChildVa, Encoded);
        WriteNode(NodeVa, N);
    }

    void SetParent(uint64_t NodeVa, uint64_t ParentVa) const {
        if (NodeVa == 0) return;
        GuestRbNode N{};
        if (!ReadNode(NodeVa, N)) return;
        uint64_t Color = N.ParentValue & 1ULL;
        N.ParentValue = (EncodeRaw(NodeVa, ParentVa, Encoded) & ~3ULL) | Color;
        WriteNode(NodeVa, N);
    }

    void SetRed(uint64_t NodeVa, bool Red) const {
        if (NodeVa == 0) return;
        GuestRbNode N{};
        if (!ReadNode(NodeVa, N)) return;
        N.ParentValue = (N.ParentValue & ~1ULL) | (Red ? 1ULL : 0ULL);
        WriteNode(NodeVa, N);
    }

    void InitNode(uint64_t NodeVa, uint64_t ParentVa, bool Red) const {
        GuestRbNode N{};
        N.Left = 0;
        N.Right = 0;
        N.ParentValue = (EncodeRaw(NodeVa, ParentVa, Encoded) & ~3ULL) | (Red ? 1ULL : 0ULL);
        WriteNode(NodeVa, N);
    }

    void ClearNode(uint64_t NodeVa) const {
        GuestRbNode Zero{};
        WriteNode(NodeVa, Zero);
    }

    uint64_t TreeMinimum(uint64_t StartVa) const {
        uint64_t Cur = StartVa;
        for (uint32_t Step = 0; Step < kMaxRbSteps && Cur != 0; ++Step) {
            uint64_t L = GetLeft(Cur);
            if (L == 0) return Cur;
            Cur = L;
        }
        return Cur;
    }

    void Transplant(uint64_t U, uint64_t V) {
        uint64_t Up = GetParent(U);
        if (Up == 0) {
            RootVa = V;
        } else if (U == GetLeft(Up)) {
            SetLeft(Up, V);
        } else {
            SetRight(Up, V);
        }
        if (V != 0) SetParent(V, Up);
    }

    void RotateLeft(uint64_t X) {
        uint64_t Y = GetRight(X);
        if (Y == 0) return;
        uint64_t YLeft = GetLeft(Y);
        SetRight(X, YLeft);
        if (YLeft != 0) SetParent(YLeft, X);
        uint64_t Xp = GetParent(X);
        SetParent(Y, Xp);
        if (Xp == 0) {
            RootVa = Y;
        } else if (X == GetLeft(Xp)) {
            SetLeft(Xp, Y);
        } else {
            SetRight(Xp, Y);
        }
        SetLeft(Y, X);
        SetParent(X, Y);
    }

    void RotateRight(uint64_t Y) {
        uint64_t X = GetLeft(Y);
        if (X == 0) return;
        uint64_t XRight = GetRight(X);
        SetLeft(Y, XRight);
        if (XRight != 0) SetParent(XRight, Y);
        uint64_t Yp = GetParent(Y);
        SetParent(X, Yp);
        if (Yp == 0) {
            RootVa = X;
        } else if (Y == GetLeft(Yp)) {
            SetLeft(Yp, X);
        } else {
            SetRight(Yp, X);
        }
        SetRight(X, Y);
        SetParent(Y, X);
    }

    void InsertFixup(uint64_t Cur) {
        for (uint32_t Step = 0; Step < kMaxRbSteps && Cur != 0 && Cur != RootVa; ++Step) {
            uint64_t P = GetParent(Cur);
            if (P == 0 || !IsRed(P)) break;
            uint64_t G = GetParent(P);
            if (G == 0) break;
            if (P == GetLeft(G)) {
                uint64_t U = GetRight(G);
                if (IsRed(U)) {
                    SetRed(P, false);
                    SetRed(U, false);
                    SetRed(G, true);
                    Cur = G;
                } else {
                    if (Cur == GetRight(P)) {
                        Cur = P;
                        RotateLeft(Cur);
                        P = GetParent(Cur);
                        G = P ? GetParent(P) : 0;
                        if (!P || !G) break;
                    }
                    SetRed(P, false);
                    SetRed(G, true);
                    RotateRight(G);
                }
            } else {
                uint64_t U = GetLeft(G);
                if (IsRed(U)) {
                    SetRed(P, false);
                    SetRed(U, false);
                    SetRed(G, true);
                    Cur = G;
                } else {
                    if (Cur == GetLeft(P)) {
                        Cur = P;
                        RotateRight(Cur);
                        P = GetParent(Cur);
                        G = P ? GetParent(P) : 0;
                        if (!P || !G) break;
                    }
                    SetRed(P, false);
                    SetRed(G, true);
                    RotateLeft(G);
                }
            }
        }
        if (RootVa != 0) {
            SetRed(RootVa, false);
            SetParent(RootVa, 0);
        }
    }

    void DeleteFixup(uint64_t X, uint64_t FixParent) {
        for (uint32_t Step = 0; Step < kMaxRbSteps && X != RootVa && !IsRed(X); ++Step) {
            uint64_t P = (X != 0) ? GetParent(X) : FixParent;
            if (P == 0) break;
            if (X == GetLeft(P)) {
                uint64_t W = GetRight(P);
                if (W == 0) break;
                if (IsRed(W)) {
                    SetRed(W, false);
                    SetRed(P, true);
                    RotateLeft(P);
                    W = GetRight(P);
                    if (W == 0) break;
                }
                if (!IsRed(GetLeft(W)) && !IsRed(GetRight(W))) {
                    SetRed(W, true);
                    X = P;
                    FixParent = GetParent(P);
                } else {
                    if (!IsRed(GetRight(W))) {
                        uint64_t WL = GetLeft(W);
                        if (WL != 0) SetRed(WL, false);
                        SetRed(W, true);
                        RotateRight(W);
                        W = GetRight(P);
                        if (W == 0) break;
                    }
                    SetRed(W, IsRed(P));
                    SetRed(P, false);
                    uint64_t WR = GetRight(W);
                    if (WR != 0) SetRed(WR, false);
                    RotateLeft(P);
                    X = RootVa;
                }
            } else {
                uint64_t W = GetLeft(P);
                if (W == 0) break;
                if (IsRed(W)) {
                    SetRed(W, false);
                    SetRed(P, true);
                    RotateRight(P);
                    W = GetLeft(P);
                    if (W == 0) break;
                }
                if (!IsRed(GetRight(W)) && !IsRed(GetLeft(W))) {
                    SetRed(W, true);
                    X = P;
                    FixParent = GetParent(P);
                } else {
                    if (!IsRed(GetLeft(W))) {
                        uint64_t WR = GetRight(W);
                        if (WR != 0) SetRed(WR, false);
                        SetRed(W, true);
                        RotateLeft(W);
                        W = GetLeft(P);
                        if (W == 0) break;
                    }
                    SetRed(W, IsRed(P));
                    SetRed(P, false);
                    uint64_t WL = GetLeft(W);
                    if (WL != 0) SetRed(WL, false);
                    RotateRight(P);
                    X = RootVa;
                }
            }
        }
        if (X != 0) SetRed(X, false);
    }
};

void h_RtlRbInsertNodeEx(PVOID TreePtr, PVOID ParentPtr, BOOLEAN Right, PVOID NodePtr) {
    uint64_t TreeVa = (uint64_t)TreePtr;
    uint64_t ParentVa = (uint64_t)ParentPtr;
    uint64_t NodeVa = (uint64_t)NodePtr;
    if (!TreeVa || !NodeVa) return;

    RbTreeCtx Ctx{ CurrentUc(), TreeVa, false, 0, 0 };
    if (!Ctx.Load()) return;

    if (Ctx.RootVa == 0 || ParentVa == 0) {
        Ctx.InitNode(NodeVa, 0, false);
        Ctx.RootVa = NodeVa;
        Ctx.MinVa = NodeVa;
        Ctx.Store();
        return;
    }

    Ctx.InitNode(NodeVa, ParentVa, true);
    if (Right != 0) {
        Ctx.SetRight(ParentVa, NodeVa);
    } else {
        Ctx.SetLeft(ParentVa, NodeVa);
        if (ParentVa == Ctx.MinVa || Ctx.MinVa == 0) {
            Ctx.MinVa = NodeVa;
        }
    }

    Ctx.InsertFixup(NodeVa);
    Ctx.Store();
}

void h_RtlRbRemoveNode(PVOID TreePtr, PVOID NodePtr) {
    uint64_t TreeVa = (uint64_t)TreePtr;
    uint64_t NodeVa = (uint64_t)NodePtr;
    if (!TreeVa || !NodeVa) return;

    RbTreeCtx Ctx{ CurrentUc(), TreeVa, false, 0, 0 };
    if (!Ctx.Load() || Ctx.RootVa == 0) return;

    bool WasMin = (NodeVa == Ctx.MinVa);
    uint64_t ZLeft = Ctx.GetLeft(NodeVa);
    uint64_t ZRight = Ctx.GetRight(NodeVa);
    uint64_t ZParent = Ctx.GetParent(NodeVa);
    bool ZOrigRed = Ctx.IsRed(NodeVa);

    uint64_t NewMin = Ctx.MinVa;
    if (WasMin) {
        NewMin = (ZRight != 0) ? Ctx.TreeMinimum(ZRight) : ZParent;
    }

    bool YOrigRed = ZOrigRed;
    uint64_t FixNode = 0;
    uint64_t FixParent = 0;

    if (ZLeft == 0) {
        FixNode = ZRight;
        FixParent = ZParent;
        Ctx.Transplant(NodeVa, ZRight);
    } else if (ZRight == 0) {
        FixNode = ZLeft;
        FixParent = ZParent;
        Ctx.Transplant(NodeVa, ZLeft);
    } else {
        uint64_t Y = Ctx.TreeMinimum(ZRight);
        YOrigRed = Ctx.IsRed(Y);
        uint64_t YRight = Ctx.GetRight(Y);
        uint64_t YParent = Ctx.GetParent(Y);
        FixNode = YRight;
        if (YParent == NodeVa) {
            FixParent = Y;
        } else {
            FixParent = YParent;
            Ctx.Transplant(Y, YRight);
            Ctx.SetRight(Y, ZRight);
            Ctx.SetParent(ZRight, Y);
        }
        Ctx.Transplant(NodeVa, Y);
        Ctx.SetLeft(Y, ZLeft);
        Ctx.SetParent(ZLeft, Y);
        Ctx.SetRed(Y, ZOrigRed);
    }

    Ctx.ClearNode(NodeVa);

    if (!YOrigRed) {
        Ctx.DeleteFixup(FixNode, FixParent);
    }
    if (Ctx.RootVa != 0) {
        Ctx.SetRed(Ctx.RootVa, false);
        Ctx.SetParent(Ctx.RootVa, 0);
    }

    if (Ctx.RootVa == 0) {
        Ctx.MinVa = 0;
    } else if (WasMin) {
        Ctx.MinVa = (NewMin != 0) ? NewMin : Ctx.TreeMinimum(Ctx.RootVa);
    }

    Ctx.Store();
}

// ---------- Dynamic Hash Table helpers ----------

bool ReadHashTable(uc_engine* Uc, uint64_t TableVa, GuestHashTable& Out) {
    return TableVa != 0 && UnicornMem::ReadGuestBytes(Uc, TableVa, &Out, sizeof(Out));
}

bool WriteHashTable(uc_engine* Uc, uint64_t TableVa, const GuestHashTable& In) {
    return TableVa != 0 && UnicornMem::WriteGuestBytes(Uc, TableVa, &In, sizeof(In));
}

bool ReadListEntry(uc_engine* Uc, uint64_t Va, GuestListEntry& Out) {
    return Va != 0 && UnicornMem::ReadGuestBytes(Uc, Va, &Out, sizeof(Out));
}

bool WriteListEntry(uc_engine* Uc, uint64_t Va, const GuestListEntry& In) {
    return Va != 0 && UnicornMem::WriteGuestBytes(Uc, Va, &In, sizeof(In));
}

uint32_t ComputeBucketIndex(const GuestHashTable& Ht, uint64_t Signature) {
    if (Ht.TableSize == 0 || Ht.Shift >= 64u) return 0;
    uint32_t Idx = (uint32_t)((Signature >> Ht.Shift) & Ht.DivisorMask);
    if (Idx < Ht.Pivot) {
        Idx = (uint32_t)((Signature >> Ht.Shift) & ((Ht.DivisorMask << 1) | 1u));
    }
    return (Idx < Ht.TableSize) ? Idx : (Idx % Ht.TableSize);
}

uint64_t GetBucketHeadVa(uc_engine* Uc, const GuestHashTable& Ht, uint32_t BucketIdx) {
    if (!Ht.Directory || BucketIdx >= Ht.TableSize) return 0;
    if (Ht.TableSize <= kHtBaseSize) {
        return Ht.Directory + (uint64_t)BucketIdx * sizeof(GuestListEntry);
    }
    uint32_t SlabIdx = BucketIdx >> kHtSlabShift;
    uint32_t Offset = BucketIdx & (kHtBaseSize - 1u);
    uint64_t SlabVa = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, Ht.Directory + (uint64_t)SlabIdx * sizeof(uint64_t), &SlabVa, sizeof(SlabVa)) || !SlabVa)
        return 0;
    return SlabVa + (uint64_t)Offset * sizeof(GuestListEntry);
}

bool InitBucketSlab(uc_engine* Uc, uint64_t BaseVa, uint32_t Count) {
    std::vector<GuestListEntry> Heads(Count);
    for (uint32_t I = 0; I < Count; ++I) {
        uint64_t HeadVa = BaseVa + (uint64_t)I * sizeof(GuestListEntry);
        Heads[I].Flink = HeadVa;
        Heads[I].Blink = HeadVa;
    }
    return UnicornMem::WriteGuestBytes(Uc, BaseVa, Heads.data(), Heads.size() * sizeof(GuestListEntry));
}

bool ListInsertAfter(uc_engine* Uc, uint64_t AfterVa, uint64_t NewVa) {
    GuestListEntry After{};
    if (!ReadListEntry(Uc, AfterVa, After) || !After.Flink) return false;
    uint64_t NextVa = After.Flink;
    GuestListEntry Next{};
    if (!ReadListEntry(Uc, NextVa, Next)) return false;

    GuestListEntry NewLink{ NextVa, AfterVa };
    if (!WriteListEntry(Uc, NewVa, NewLink)) return false;
    After.Flink = NewVa;
    Next.Blink = NewVa;
    if (NextVa == AfterVa) {
        After.Blink = NewVa;
        return WriteListEntry(Uc, AfterVa, After);
    }
    return WriteListEntry(Uc, AfterVa, After) && WriteListEntry(Uc, NextVa, Next);
}

bool ListUnlink(uc_engine* Uc, uint64_t NodeVa, GuestListEntry* OutOld = nullptr) {
    GuestListEntry Cur{};
    if (!ReadListEntry(Uc, NodeVa, Cur) || !Cur.Flink || !Cur.Blink) return false;
    if (OutOld) *OutOld = Cur;
    if (Cur.Flink == NodeVa && Cur.Blink == NodeVa) return true;

    GuestListEntry Prev{}, Next{};
    if (!ReadListEntry(Uc, Cur.Blink, Prev) || !ReadListEntry(Uc, Cur.Flink, Next)) return false;
    Prev.Flink = Cur.Flink;
    Next.Blink = Cur.Blink;
    if (Cur.Blink == Cur.Flink) {
        Prev.Blink = Cur.Flink;
        return WriteListEntry(Uc, Cur.Blink, Prev);
    }
    return WriteListEntry(Uc, Cur.Blink, Prev) && WriteListEntry(Uc, Cur.Flink, Next);
}

bool BucketHasRealEntries(uc_engine* Uc, uint64_t HeadVa) {
    GuestListEntry Head{};
    if (!ReadListEntry(Uc, HeadVa, Head)) return false;
    uint64_t Cur = Head.Flink;
    for (uint32_t Step = 0; Step < kMaxListWalk && Cur != 0 && Cur != HeadVa; ++Step) {
        if (!IsActiveEnumNode(Cur)) return true;
        GuestListEntry Link{};
        if (!ReadListEntry(Uc, Cur, Link)) break;
        Cur = Link.Flink;
    }
    return false;
}

bool IsPowerOfTwo(uint32_t Val) {
    return Val != 0 && (Val & (Val - 1u)) == 0;
}

BOOLEAN CreateHashTableCommon(uint64_t* HashTableOutUc, uint32_t InitialSize, uint32_t Shift, uint32_t Flags) {
    if (!HashTableOutUc || Flags != 0 || Shift >= 64u) return FALSE;
    if (InitialSize == 0 || InitialSize > kHtMaxSize || !IsPowerOfTwo(InitialSize)) return FALSE;

    uc_engine* Uc = CurrentUc();
    if (!Uc) return FALSE;

    uint64_t TableVa = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)HashTableOutUc, &TableVa, sizeof(TableVa))) return FALSE;

    bool AllocatedHeader = false;
    if (TableVa == 0) {
        TableVa = UnicornMem::AllocatePoolWithTag(Uc, sizeof(GuestHashTable), 'tHsR');
        if (!TableVa) return FALSE;
        AllocatedHeader = true;
    }

    uint64_t DirVa = 0;
    std::vector<uint64_t> AllocatedSlabs;
    auto Rollback = [&]() {
        for (uint64_t SlabVa : AllocatedSlabs) {
            if (IsOwnedPoolBase(SlabVa)) UnicornMem::FreePool(Uc, SlabVa);
        }
        if (DirVa && IsOwnedPoolBase(DirVa)) UnicornMem::FreePool(Uc, DirVa);
        if (AllocatedHeader && IsOwnedPoolBase(TableVa)) UnicornMem::FreePool(Uc, TableVa);
    };

    if (InitialSize <= kHtBaseSize) {
        DirVa = UnicornMem::AllocatePoolWithTag(Uc, (uint64_t)InitialSize * sizeof(GuestListEntry), 'tHsR');
        if (!DirVa || !InitBucketSlab(Uc, DirVa, InitialSize)) {
            Rollback();
            return FALSE;
        }
    } else {
        uint32_t NumSlabs = InitialSize >> kHtSlabShift;
        DirVa = UnicornMem::AllocatePoolWithTag(Uc, (uint64_t)NumSlabs * sizeof(uint64_t), 'tHsR');
        if (!DirVa) {
            Rollback();
            return FALSE;
        }
        std::vector<uint64_t> SlabPtrs(NumSlabs, 0);
        for (uint32_t I = 0; I < NumSlabs; ++I) {
            uint64_t SlabVa = UnicornMem::AllocatePoolWithTag(Uc, (uint64_t)kHtBaseSize * sizeof(GuestListEntry), 'tHsR');
            if (!SlabVa || !InitBucketSlab(Uc, SlabVa, kHtBaseSize)) {
                if (SlabVa && IsOwnedPoolBase(SlabVa)) UnicornMem::FreePool(Uc, SlabVa);
                Rollback();
                return FALSE;
            }
            SlabPtrs[I] = SlabVa;
            AllocatedSlabs.push_back(SlabVa);
        }
        if (!UnicornMem::WriteGuestBytes(Uc, DirVa, SlabPtrs.data(), SlabPtrs.size() * sizeof(uint64_t))) {
            Rollback();
            return FALSE;
        }
    }

    GuestHashTable Ht{};
    Ht.Flags = AllocatedHeader ? kHtFlagAllocated : 0u;
    Ht.Shift = Shift;
    Ht.TableSize = InitialSize;
    Ht.Pivot = 0u;
    Ht.DivisorMask = InitialSize - 1u;
    Ht.NumEntries = 0u;
    Ht.NonEmptyBuckets = 0u;
    Ht.NumEnumerators = 0u;
    Ht.Directory = DirVa;

    if (!WriteHashTable(Uc, TableVa, Ht)) {
        Rollback();
        return FALSE;
    }
    if (AllocatedHeader && !UnicornMem::WriteGuestBytes(Uc, (uint64_t)HashTableOutUc, &TableVa, sizeof(TableVa))) {
        Rollback();
        return FALSE;
    }
    return TRUE;
}

BOOLEAN h_RtlCreateHashTable(uint64_t* HashTable, ULONG Shift, ULONG Flags) {
    return CreateHashTableCommon(HashTable, kHtBaseSize, Shift, Flags);
}

BOOLEAN h_RtlCreateHashTableEx(uint64_t* HashTable, ULONG InitialSize, ULONG Shift, ULONG Flags) {
    return CreateHashTableCommon(HashTable, InitialSize, Shift, Flags);
}

void h_RtlDeleteHashTable(PVOID HashTablePtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    if (!TableVa) return;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht)) return;

    if (Ht.Directory != 0) {
        if (Ht.TableSize > kHtBaseSize) {
            uint32_t NumSlabs = (Ht.TableSize + kHtBaseSize - 1u) / kHtBaseSize;
            for (uint32_t I = 0; I < NumSlabs; ++I) {
                uint64_t SlabVa = 0;
                if (UnicornMem::ReadGuestBytes(Uc, Ht.Directory + (uint64_t)I * sizeof(uint64_t), &SlabVa, sizeof(SlabVa))) {
                    if (SlabVa && IsOwnedPoolBase(SlabVa)) UnicornMem::FreePool(Uc, SlabVa);
                }
            }
        }
        if (IsOwnedPoolBase(Ht.Directory)) UnicornMem::FreePool(Uc, Ht.Directory);
    }

    bool FreeHeader = (Ht.Flags & kHtFlagAllocated) != 0;
    GuestHashTable Zero{};
    WriteHashTable(Uc, TableVa, Zero);
    if (FreeHeader && IsOwnedPoolBase(TableVa)) {
        UnicornMem::FreePool(Uc, TableVa);
    }
}

BOOLEAN h_RtlInsertEntryHashTable(PVOID HashTablePtr, PVOID EntryPtr, uint64_t Signature, PVOID ContextPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    uint64_t EntryVa = (uint64_t)EntryPtr;
    if (!TableVa || !EntryVa) return FALSE;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht) || !Ht.Directory || Ht.TableSize == 0) return FALSE;

    uint64_t HeadVa = 0;
    uint64_t InsertAfterVa = 0;
    if (ContextPtr != nullptr) {
        GuestHashContext Ctx{};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx)) &&
            Ctx.ChainHead != 0 && Ctx.Signature == Signature) {
            HeadVa = Ctx.ChainHead;
            InsertAfterVa = (Ctx.PrevLinkage != 0) ? Ctx.PrevLinkage : HeadVa;
        }
    }
    if (!HeadVa) {
        uint32_t Idx = ComputeBucketIndex(Ht, Signature);
        HeadVa = GetBucketHeadVa(Uc, Ht, Idx);
        InsertAfterVa = HeadVa;
    }
    if (!HeadVa) return FALSE;

    bool WasEmpty = !BucketHasRealEntries(Uc, HeadVa);
    GuestHashEntry Entry{};
    Entry.Signature = Signature;
    if (!UnicornMem::WriteGuestBytes(Uc, EntryVa + offsetof(GuestHashEntry, Signature), &Entry.Signature, sizeof(Entry.Signature)))
        return FALSE;
    if (!ListInsertAfter(Uc, InsertAfterVa, EntryVa)) return FALSE;

    Ht.NumEntries++;
    if (WasEmpty) Ht.NonEmptyBuckets++;
    return WriteHashTable(Uc, TableVa, Ht) ? TRUE : FALSE;
}

BOOLEAN h_RtlRemoveEntryHashTable(PVOID HashTablePtr, PVOID EntryPtr, PVOID ContextPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    uint64_t EntryVa = (uint64_t)EntryPtr;
    if (!TableVa || !EntryVa) return FALSE;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht) || !Ht.Directory || Ht.TableSize == 0) return FALSE;

    GuestHashEntry Entry{};
    if (!UnicornMem::ReadGuestBytes(Uc, EntryVa, &Entry, sizeof(Entry))) return FALSE;

    GuestListEntry OldLink{};
    if (!ListUnlink(Uc, EntryVa, &OldLink)) return FALSE;

    GuestListEntry Cleared{};
    WriteListEntry(Uc, EntryVa, Cleared);

    if (Ht.NumEntries > 0) Ht.NumEntries--;

    uint64_t HeadVa = 0;
    if (ContextPtr != nullptr) {
        GuestHashContext Ctx{};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx))) {
            HeadVa = Ctx.ChainHead;
        }
    }
    if (!HeadVa) {
        HeadVa = GetBucketHeadVa(Uc, Ht, ComputeBucketIndex(Ht, Entry.Signature));
    }
    if (HeadVa && !BucketHasRealEntries(Uc, HeadVa) && Ht.NonEmptyBuckets > 0) {
        Ht.NonEmptyBuckets--;
    }

    return WriteHashTable(Uc, TableVa, Ht) ? TRUE : FALSE;
}

uint64_t h_RtlLookupEntryHashTable(PVOID HashTablePtr, uint64_t Signature, PVOID ContextPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    if (!TableVa) return 0;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht) || !Ht.Directory || Ht.TableSize == 0) return 0;

    uint64_t HeadVa = GetBucketHeadVa(Uc, Ht, ComputeBucketIndex(Ht, Signature));
    if (!HeadVa) return 0;
    GuestListEntry Head{};
    if (!ReadListEntry(Uc, HeadVa, Head)) return 0;

    uint64_t Prev = HeadVa;
    uint64_t Cur = Head.Flink;
    for (uint32_t Step = 0; Step < kMaxListWalk && Cur != 0 && Cur != HeadVa; ++Step) {
        GuestHashEntry Entry{};
        if (!UnicornMem::ReadGuestBytes(Uc, Cur, &Entry, sizeof(Entry))) break;
        if (!IsActiveEnumNode(Cur) && Entry.Signature == Signature) {
            if (ContextPtr != nullptr) {
                GuestHashContext Ctx{ HeadVa, Prev, Signature };
                UnicornMem::WriteGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx));
            }
            return Cur;
        }
        Prev = Cur;
        Cur = Entry.Linkage.Flink;
    }

    if (ContextPtr != nullptr) {
        GuestHashContext Ctx{ HeadVa, Prev, Signature };
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx));
    }
    return 0;
}

uint64_t h_RtlGetNextEntryHashTable(PVOID HashTablePtr, PVOID ContextPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    if (!TableVa || !ContextPtr) return 0;
    uc_engine* Uc = CurrentUc();
    GuestHashContext Ctx{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx))) return 0;
    if (!Ctx.ChainHead || !Ctx.PrevLinkage) return 0;

    GuestListEntry PrevLink{};
    if (!ReadListEntry(Uc, Ctx.PrevLinkage, PrevLink)) return 0;
    uint64_t Prev = PrevLink.Flink;
    if (!Prev || Prev == Ctx.ChainHead) return 0;

    GuestListEntry LastLink{};
    if (!ReadListEntry(Uc, Prev, LastLink)) return 0;
    uint64_t Cur = LastLink.Flink;

    for (uint32_t Step = 0; Step < kMaxListWalk && Cur != 0 && Cur != Ctx.ChainHead; ++Step) {
        GuestHashEntry Entry{};
        if (!UnicornMem::ReadGuestBytes(Uc, Cur, &Entry, sizeof(Entry))) break;
        if (!IsActiveEnumNode(Cur) && Entry.Signature == Ctx.Signature) {
            Ctx.PrevLinkage = Prev;
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)ContextPtr, &Ctx, sizeof(Ctx));
            return Cur;
        }
        Prev = Cur;
        Cur = Entry.Linkage.Flink;
    }
    return 0;
}

BOOLEAN h_RtlInitEnumerationHashTable(PVOID HashTablePtr, PVOID EnumeratorPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    uint64_t EnumVa = (uint64_t)EnumeratorPtr;
    if (!TableVa || !EnumVa) return FALSE;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht) || !Ht.Directory || Ht.TableSize == 0) return FALSE;

    uint64_t HeadVa = GetBucketHeadVa(Uc, Ht, 0u);
    if (!HeadVa) return FALSE;

    GuestHashEnumerator Enum{};
    Enum.ChainHead = HeadVa;
    Enum.BucketIndex = 0u;
    if (!UnicornMem::WriteGuestBytes(Uc, EnumVa, &Enum, sizeof(Enum))) return FALSE;
    if (!ListInsertAfter(Uc, HeadVa, EnumVa)) return FALSE;

    TrackEnumNode(EnumVa);
    Ht.NumEnumerators++;
    WriteHashTable(Uc, TableVa, Ht);
    return TRUE;
}

uint64_t h_RtlEnumerateEntryHashTable(PVOID HashTablePtr, PVOID EnumeratorPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    uint64_t EnumVa = (uint64_t)EnumeratorPtr;
    if (!TableVa || !EnumVa) return 0;
    uc_engine* Uc = CurrentUc();
    GuestHashTable Ht{};
    if (!ReadHashTable(Uc, TableVa, Ht) || !Ht.Directory || Ht.TableSize == 0) return 0;

    GuestHashEnumerator Enum{};
    if (!UnicornMem::ReadGuestBytes(Uc, EnumVa, &Enum, sizeof(Enum)) || !Enum.ChainHead) return 0;

    for (uint32_t Guard = 0; Guard < Ht.TableSize + kMaxListWalk; ++Guard) {
        if (!UnicornMem::ReadGuestBytes(Uc, EnumVa, &Enum, sizeof(Enum))) return 0;
        uint64_t Cur = Enum.HashEntry.Linkage.Flink;
        if (!Cur) return 0;

        while (Cur != 0 && Cur != Enum.ChainHead) {
            GuestListEntry CurLink{};
            if (!ReadListEntry(Uc, Cur, CurLink)) return 0;
            if (!IsActiveEnumNode(Cur)) {
                // Reposition sentinel immediately after Cur so removing Cur mid-loop is safe.
                ListUnlink(Uc, EnumVa);
                if (!ListInsertAfter(Uc, Cur, EnumVa)) return 0;
                if (!UnicornMem::WriteGuestBytes(Uc, EnumVa + offsetof(GuestHashEnumerator, ChainHead),
                        &Enum.ChainHead, sizeof(Enum.ChainHead) + sizeof(Enum.BucketIndex)))
                    return 0;
                return Cur;
            }
            Cur = CurLink.Flink;
        }

        // Current bucket exhausted; unlink sentinel and advance to next bucket.
        ListUnlink(Uc, EnumVa);
        Enum.BucketIndex++;
        if (Enum.BucketIndex >= Ht.TableSize) {
            Enum.HashEntry.Linkage.Flink = EnumVa;
            Enum.HashEntry.Linkage.Blink = EnumVa;
            Enum.ChainHead = 0;
            UnicornMem::WriteGuestBytes(Uc, EnumVa, &Enum, sizeof(Enum));
            return 0;
        }

        uint64_t NextHead = GetBucketHeadVa(Uc, Ht, Enum.BucketIndex);
        if (!NextHead) return 0;
        Enum.ChainHead = NextHead;
        if (!UnicornMem::WriteGuestBytes(Uc, EnumVa + offsetof(GuestHashEnumerator, ChainHead),
                &Enum.ChainHead, sizeof(Enum.ChainHead) + sizeof(Enum.BucketIndex)))
            return 0;
        if (!ListInsertAfter(Uc, NextHead, EnumVa)) return 0;
    }
    return 0;
}

void h_RtlEndEnumerationHashTable(PVOID HashTablePtr, PVOID EnumeratorPtr) {
    uint64_t TableVa = (uint64_t)HashTablePtr;
    uint64_t EnumVa = (uint64_t)EnumeratorPtr;
    if (!TableVa || !EnumVa) return;
    uc_engine* Uc = CurrentUc();

    GuestHashEnumerator Enum{};
    if (UnicornMem::ReadGuestBytes(Uc, EnumVa, &Enum, sizeof(Enum))) {
        if (Enum.ChainHead != 0 && Enum.HashEntry.Linkage.Flink != 0 && Enum.HashEntry.Linkage.Blink != 0) {
            ListUnlink(Uc, EnumVa);
        }
    }
    UntrackEnumNode(EnumVa);

    GuestHashEnumerator Zero{};
    UnicornMem::WriteGuestBytes(Uc, EnumVa, &Zero, sizeof(Zero));

    GuestHashTable Ht{};
    if (ReadHashTable(Uc, TableVa, Ht) && Ht.NumEnumerators > 0) {
        Ht.NumEnumerators--;
        WriteHashTable(Uc, TableVa, Ht);
    }
}

} // namespace

namespace RtlRbHash {

void RegisterExports() {
    Provider::AddFuncImpl("RtlRbInsertNodeEx", h_RtlRbInsertNodeEx);
    Provider::AddFuncImpl("RtlRbRemoveNode", h_RtlRbRemoveNode);

    Provider::AddFuncImpl("RtlCreateHashTable", h_RtlCreateHashTable);
    Provider::AddFuncImpl("RtlCreateHashTableEx", h_RtlCreateHashTableEx);
    Provider::AddFuncImpl("RtlDeleteHashTable", h_RtlDeleteHashTable);
    Provider::AddFuncImpl("RtlInsertEntryHashTable", h_RtlInsertEntryHashTable);
    Provider::AddFuncImpl("RtlRemoveEntryHashTable", h_RtlRemoveEntryHashTable);
    Provider::AddFuncImpl("RtlLookupEntryHashTable", h_RtlLookupEntryHashTable);
    Provider::AddFuncImpl("RtlGetNextEntryHashTable", h_RtlGetNextEntryHashTable);
    Provider::AddFuncImpl("RtlInitEnumerationHashTable", h_RtlInitEnumerationHashTable);
    Provider::AddFuncImpl("RtlEnumerateEntryHashTable", h_RtlEnumerateEntryHashTable);
    Provider::AddFuncImpl("RtlEndEnumerationHashTable", h_RtlEndEnumerationHashTable);
}

void ResetAll() {
    std::lock_guard<std::mutex> Guard(gHashMu);
    gActiveEnumNodes.clear();
}

} // namespace RtlRbHash
