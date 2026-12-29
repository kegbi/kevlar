#include "include/common.h"
#include "api/rtl/rtl_ver_crt.h"
#include "core/registry/virtual_fs.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

constexpr NTSTATUS kStatusRevisionMismatch = (NTSTATUS)0xC0000059L;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;
constexpr size_t kMaxSortBytes = 64u * 1024u * 1024u;
constexpr size_t kMaxSortWidth = 64u * 1024u;
constexpr uint32_t kMaxStartRoutines = 64u;
constexpr size_t kMaxUnexpectedLogs = 256u;
constexpr size_t kMaxStateStrChars = 1024u;

constexpr uint32_t kVerMinorVersion = 0x0000001u;
constexpr uint32_t kVerMajorVersion = 0x0000002u;
constexpr uint32_t kVerBuildNumber = 0x0000004u;
constexpr uint32_t kVerPlatformId = 0x0000008u;
constexpr uint32_t kVerSpMinor = 0x0000010u;
constexpr uint32_t kVerSpMajor = 0x0000020u;
constexpr uint32_t kVerSuiteName = 0x0000040u;
constexpr uint32_t kVerProductType = 0x0000080u;

constexpr uint8_t kVerEqual = 1u;
constexpr uint8_t kVerGreater = 2u;
constexpr uint8_t kVerGreaterEqual = 3u;
constexpr uint8_t kVerLess = 4u;
constexpr uint8_t kVerLessEqual = 5u;
constexpr uint8_t kVerAnd = 6u;
constexpr uint8_t kVerOr = 7u;

struct GuestOsVersionInfoExW {
    uint32_t Size;
    uint32_t MajorVersion;
    uint32_t MinorVersion;
    uint32_t BuildNumber;
    uint32_t PlatformId;
    uint16_t CsdVersion[128];
    uint16_t ServicePackMajor;
    uint16_t ServicePackMinor;
    uint16_t SuiteMask;
    uint8_t ProductType;
    uint8_t Reserved;
};
static_assert(sizeof(GuestOsVersionInfoExW) == 0x11C, "RTL_OSVERSIONINFOEXW must be 0x11C bytes");

constexpr std::array<uint32_t, 256> BuildCrc32Table() {
    std::array<uint32_t, 256> Tbl{};
    for (uint32_t I = 0; I < 256u; ++I) {
        uint32_t C = I;
        for (int J = 0; J < 8; ++J) {
            C = (C & 1u) ? (0xEDB88320u ^ (C >> 1)) : (C >> 1);
        }
        Tbl[I] = C;
    }
    return Tbl;
}

constexpr auto kCrc32Table = BuildCrc32Table();

// Leaf mutex: never held across guest invocations or pool operations.
std::mutex gLogMu;
std::unordered_set<uint64_t> gLoggedCodepaths;
bool gLoggedStartRoutinesEntry = false;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

// ---------- Version Verification (2 exports) ----------

uint64_t h_VerSetConditionMask(uint64_t ConditionMask, uint32_t TypeMask, uint8_t Condition) {
    uint64_t MaskedCond = (uint64_t)(Condition & 0x7u);
    for (uint32_t Bit = 0; Bit < 8u; ++Bit) {
        if ((TypeMask & (1u << Bit)) != 0) {
            uint32_t Shift = Bit * 3u;
            ConditionMask &= ~(0x7ULL << Shift);
            ConditionMask |= (MaskedCond << Shift);
        }
    }
    return ConditionMask;
}

uint8_t ExtractCond(uint64_t ConditionMask, uint32_t TypeBitIndex) {
    return (uint8_t)((ConditionMask >> (TypeBitIndex * 3u)) & 0x7u);
}

bool CheckSimpleCond(uint32_t Actual, uint32_t Required, uint8_t Cond, bool& OutInvalid) {
    OutInvalid = false;
    switch (Cond) {
    case kVerEqual:        return Actual == Required;
    case kVerGreater:      return Actual > Required;
    case kVerGreaterEqual: return Actual >= Required;
    case kVerLess:         return Actual < Required;
    case kVerLessEqual:    return Actual <= Required;
    default:               OutInvalid = true; return false;
    }
}

NTSTATUS h_RtlVerifyVersionInfo(PVOID VersionInfoUc, ULONG TypeMask, ULONGLONG ConditionMask) {
    if (!VersionInfoUc || TypeMask == 0) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    uint32_t StructSize = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)VersionInfoUc, &StructSize, sizeof(StructSize)))
        return STATUS_INVALID_PARAMETER;

    bool NeedsEx = (TypeMask & (kVerSpMajor | kVerSpMinor | kVerSuiteName | kVerProductType)) != 0;
    uint32_t MinSize = NeedsEx ? (uint32_t)sizeof(GuestOsVersionInfoExW) : 0x114u;
    if (StructSize < MinSize) return STATUS_INVALID_PARAMETER;

    GuestOsVersionInfoExW Req{};
    size_t ToRead = (std::min)((size_t)StructSize, sizeof(Req));
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)VersionInfoUc, &Req, ToRead))
        return STATUS_INVALID_PARAMETER;

    const auto Os = KevlarTelemetry::GetEffectiveOsVersion();
    const uint32_t ActMajor = Os.Major;
    const uint32_t ActMinor = Os.Minor;
    const uint32_t ActBuild = Os.Build;
    const uint32_t ActPlatform = 2u; // VER_PLATFORM_WIN32_NT
    const uint32_t ActSpMajor = 0u;
    const uint32_t ActSpMinor = 0u;
    const uint16_t ActSuite = Os.SuiteMask;
    const uint32_t ActProduct = Os.ProductType;

    // Hierarchical fields: (Major, Minor, ServicePackMajor, ServicePackMinor)
    struct HierField { uint32_t Mask; uint32_t BitIdx; uint32_t Actual; uint32_t Required; };
    const HierField Hier[] = {
        { kVerMajorVersion, 1u, ActMajor, Req.MajorVersion },
        { kVerMinorVersion, 0u, ActMinor, Req.MinorVersion },
        { kVerSpMajor,      5u, ActSpMajor, (uint32_t)Req.ServicePackMajor },
        { kVerSpMinor,      4u, ActSpMinor, (uint32_t)Req.ServicePackMinor },
    };

    bool ShortCircuitPass = false;
    bool NeedStrictGreater = false;
    bool NeedStrictLess = false;

    for (const auto& F : Hier) {
        if ((TypeMask & F.Mask) == 0) continue;
        uint8_t Cond = ExtractCond(ConditionMask, F.BitIdx);
        switch (Cond) {
        case kVerEqual:
            if (F.Actual != F.Required) return kStatusRevisionMismatch;
            break;
        case kVerGreater:
            if (F.Actual > F.Required) { ShortCircuitPass = true; }
            else if (F.Actual < F.Required) return kStatusRevisionMismatch;
            else NeedStrictGreater = true;
            break;
        case kVerGreaterEqual:
            if (F.Actual > F.Required) { ShortCircuitPass = true; }
            else if (F.Actual < F.Required) return kStatusRevisionMismatch;
            break;
        case kVerLess:
            if (F.Actual < F.Required) { ShortCircuitPass = true; }
            else if (F.Actual > F.Required) return kStatusRevisionMismatch;
            else NeedStrictLess = true;
            break;
        case kVerLessEqual:
            if (F.Actual < F.Required) { ShortCircuitPass = true; }
            else if (F.Actual > F.Required) return kStatusRevisionMismatch;
            break;
        default:
            return STATUS_INVALID_PARAMETER;
        }
        if (ShortCircuitPass) break;
    }

    if (!ShortCircuitPass && (NeedStrictGreater || NeedStrictLess)) {
        return kStatusRevisionMismatch;
    }

    bool Invalid = false;
    if ((TypeMask & kVerBuildNumber) != 0) {
        if (!CheckSimpleCond(ActBuild, Req.BuildNumber, ExtractCond(ConditionMask, 2u), Invalid))
            return Invalid ? STATUS_INVALID_PARAMETER : kStatusRevisionMismatch;
    }
    if ((TypeMask & kVerPlatformId) != 0) {
        if (!CheckSimpleCond(ActPlatform, Req.PlatformId, ExtractCond(ConditionMask, 3u), Invalid))
            return Invalid ? STATUS_INVALID_PARAMETER : kStatusRevisionMismatch;
    }
    if ((TypeMask & kVerProductType) != 0) {
        if (!CheckSimpleCond(ActProduct, (uint32_t)Req.ProductType, ExtractCond(ConditionMask, 7u), Invalid))
            return Invalid ? STATUS_INVALID_PARAMETER : kStatusRevisionMismatch;
    }
    if ((TypeMask & kVerSuiteName) != 0) {
        uint8_t Cond = ExtractCond(ConditionMask, 6u);
        if (Cond == kVerAnd) {
            if ((ActSuite & Req.SuiteMask) != Req.SuiteMask) return kStatusRevisionMismatch;
        } else if (Cond == kVerOr) {
            if (Req.SuiteMask != 0 && (ActSuite & Req.SuiteMask) == 0) return kStatusRevisionMismatch;
        } else {
            return STATUS_INVALID_PARAMETER;
        }
    }

    return STATUS_SUCCESS;
}

// ---------- CRC32 & Kernel CRT (9 exports) ----------

ULONG h_RtlComputeCrc32(ULONG InitialCrc, const uint8_t* BufferUc, INT Length) {
    if (Length <= 0 || !BufferUc) return InitialCrc;
    uc_engine* Uc = CurrentUc();
    uint32_t Crc = ~InitialCrc;
    uint64_t Va = (uint64_t)BufferUc;
    size_t Remaining = (size_t)Length;
    uint8_t Chunk[4096];

    while (Remaining > 0) {
        size_t N = (std::min)(Remaining, sizeof(Chunk));
        if (!UnicornMem::ReadGuestBytes(Uc, Va, Chunk, N)) {
            return (Remaining == (size_t)Length) ? InitialCrc : ~Crc;
        }
        for (size_t I = 0; I < N; ++I) {
            Crc = kCrc32Table[(Crc ^ Chunk[I]) & 0xFFu] ^ (Crc >> 8);
        }
        Va += N;
        Remaining -= N;
    }
    return ~Crc;
}

int32_t InvokeGuestComparator(
    UnicornEmu::GuestCallbackSession& Session,
    uint64_t CmpUc,
    uint64_t ArgA,
    uint64_t ArgB,
    bool& Ok) {
    if (KevlarGlobal::StopRequested) { Ok = false; return 0; }
    uint64_t Ret = 0;
    if (!Session.Call(CmpUc, ArgA, ArgB, 0, 0, 2, &Ret)) {
        Ok = false;
        return 0;
    }
    return (int32_t)(uint32_t)Ret;
}

bool SwapGuestElements(uc_engine* Uc, uint64_t VaA, uint64_t VaB, size_t Width,
    uint8_t* StackA, uint8_t* StackB, std::vector<uint8_t>& VecA, std::vector<uint8_t>& VecB) {
    if (VaA == VaB) return true;
    uint8_t* BufA = StackA;
    uint8_t* BufB = StackB;
    if (Width > 256u) {
        if (VecA.size() < Width) VecA.resize(Width);
        if (VecB.size() < Width) VecB.resize(Width);
        BufA = VecA.data();
        BufB = VecB.data();
    }
    if (!UnicornMem::ReadGuestBytes(Uc, VaA, BufA, Width) ||
        !UnicornMem::ReadGuestBytes(Uc, VaB, BufB, Width))
        return false;
    return UnicornMem::WriteGuestBytes(Uc, VaA, BufB, Width) &&
           UnicornMem::WriteGuestBytes(Uc, VaB, BufA, Width);
}

void h_qsort(PVOID BaseUc, size_t Num, size_t Width, PVOID CompareFnUc) {
    uint64_t Base = (uint64_t)BaseUc;
    uint64_t CmpUc = (uint64_t)CompareFnUc;
    if (!Base || !CmpUc || Num <= 1u || Width == 0) return;
    if (Width > kMaxSortWidth || Num > SIZE_MAX / Width) return;
    if (Num * Width > kMaxSortBytes) return;

    UnicornEmu::GuestCallbackSession Session(0);
    if (!Session.IsReady()) return;
    uc_engine* Uc = CurrentUc();
    uint8_t StackA[256];
    uint8_t StackB[256];
    std::vector<uint8_t> VecA, VecB;
    bool Ok = true;

    auto SiftDown = [&](size_t Root, size_t HeapSize) {
        while (Ok && !KevlarGlobal::StopRequested) {
            size_t Left = Root * 2u + 1u;
            if (Left >= HeapSize) break;
            size_t Largest = Root;
            if (InvokeGuestComparator(Session, CmpUc, Base + Left * Width, Base + Largest * Width, Ok) > 0) {
                Largest = Left;
            }
            if (!Ok) break;
            size_t Right = Left + 1u;
            if (Right < HeapSize) {
                if (InvokeGuestComparator(Session, CmpUc, Base + Right * Width, Base + Largest * Width, Ok) > 0) {
                    Largest = Right;
                }
                if (!Ok) break;
            }
            if (Largest == Root) break;
            if (!SwapGuestElements(Uc, Base + Root * Width, Base + Largest * Width, Width, StackA, StackB, VecA, VecB)) {
                Ok = false;
                break;
            }
            Root = Largest;
        }
    };

    for (size_t I = Num / 2u; I > 0 && Ok && !KevlarGlobal::StopRequested; --I) {
        SiftDown(I - 1u, Num);
    }
    for (size_t End = Num - 1u; End > 0 && Ok && !KevlarGlobal::StopRequested; --End) {
        if (!SwapGuestElements(Uc, Base, Base + End * Width, Width, StackA, StackB, VecA, VecB)) break;
        SiftDown(0u, End);
    }
}

uint64_t h_bsearch(const void* KeyUc, const void* BaseUc, size_t Num, size_t Width, PVOID CompareFnUc) {
    uint64_t Key = (uint64_t)KeyUc;
    uint64_t Base = (uint64_t)BaseUc;
    uint64_t CmpUc = (uint64_t)CompareFnUc;
    if (!Key || !Base || !CmpUc || Num == 0 || Width == 0) return 0;
    if (Num > SIZE_MAX / Width) return 0;

    UnicornEmu::GuestCallbackSession Session(0);
    if (!Session.IsReady()) return 0;
    size_t Low = 0;
    size_t High = Num;
    bool Ok = true;
    while (Low < High && !KevlarGlobal::StopRequested) {
        size_t Mid = Low + (High - Low) / 2u;
        uint64_t ElemVa = Base + Mid * Width;
        int32_t Cmp = InvokeGuestComparator(Session, CmpUc, Key, ElemVa, Ok);
        if (!Ok) return 0;
        if (Cmp == 0) return ElemVa;
        if (Cmp < 0) High = Mid;
        else Low = Mid + 1u;
    }
    return 0;
}

size_t h_strnlen(const char* StrUc, size_t MaxCount) {
    if (!StrUc || MaxCount == 0) return 0;
    uc_engine* Uc = CurrentUc();
    uint64_t Va = (uint64_t)StrUc;
    size_t Count = 0;
    uint8_t Buf[256];

    while (Count < MaxCount) {
        size_t PageRem = (size_t)(0x1000ULL - (Va & 0xFFFULL));
        size_t Want = (std::min)({ MaxCount - Count, PageRem, sizeof(Buf) });
        if (!UnicornMem::ReadGuestBytes(Uc, Va, Buf, Want)) break;
        for (size_t I = 0; I < Want; ++I) {
            if (Buf[I] == 0) return Count + I;
        }
        Count += Want;
        Va += Want;
    }
    return Count;
}

size_t h_wcsnlen(const wchar_t* StrUc, size_t MaxCount) {
    if (!StrUc || MaxCount == 0) return 0;
    uc_engine* Uc = CurrentUc();
    uint64_t Va = (uint64_t)StrUc;
    size_t Count = 0;
    uint16_t Buf[128];

    while (Count < MaxCount) {
        size_t PageRemBytes = (size_t)(0x1000ULL - (Va & 0xFFFULL));
        size_t PageRemChars = PageRemBytes / sizeof(uint16_t);
        if (PageRemChars == 0) {
            uint16_t Ch = 0;
            if (!UnicornMem::ReadGuestBytes(Uc, Va, &Ch, sizeof(Ch))) break;
            if (Ch == 0) return Count;
            Count++;
            Va += sizeof(uint16_t);
            continue;
        }
        size_t WantChars = (std::min)({ MaxCount - Count, PageRemChars, (size_t)128u });
        if (!UnicornMem::ReadGuestBytes(Uc, Va, Buf, WantChars * sizeof(uint16_t))) break;
        for (size_t I = 0; I < WantChars; ++I) {
            if (Buf[I] == 0) return Count + I;
        }
        Count += WantChars;
        Va += WantChars * sizeof(uint16_t);
    }
    return Count;
}

bool IsDbcsLeadByteForCp(UINT CodePage, uint8_t Byte) {
    CPINFO Info{};
    if (!GetCPInfo(CodePage, &Info) || Info.MaxCharSize <= 1) return false;
    for (size_t I = 0; I + 1 < MAX_LEADBYTES; I += 2) {
        uint8_t Start = Info.LeadByte[I];
        uint8_t End = Info.LeadByte[I + 1];
        if (Start == 0 && End == 0) break;
        if (Byte >= Start && Byte <= End) return true;
    }
    return false;
}

WCHAR h_RtlAnsiCharToUnicodeChar(PUCHAR* SourceCharPtrUc) {
    if (!SourceCharPtrUc) return 0;
    uc_engine* Uc = CurrentUc();
    uint64_t CurPtr = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)SourceCharPtrUc, &CurPtr, sizeof(CurPtr)) || !CurPtr)
        return 0;

    uint8_t Bytes[2] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, CurPtr, &Bytes[0], 1u)) return 0;

    UINT CodePage = NlsAnsiCodePage ? (UINT)NlsAnsiCodePage : 1252u;
    int ByteCount = 1;
    WCHAR OutCh = 0;

    if (Bytes[0] != 0 && IsDbcsLeadByteForCp(CodePage, Bytes[0])) {
        if (UnicornMem::ReadGuestBytes(Uc, CurPtr + 1u, &Bytes[1], 1u) && Bytes[1] != 0) {
            ByteCount = 2;
        }
    }

    if (Bytes[0] != 0) {
        if (MultiByteToWideChar(CodePage, 0, (const char*)Bytes, ByteCount, &OutCh, 1) <= 0) {
            OutCh = (WCHAR)Bytes[0];
        }
    }

    uint64_t UpdatedPtr = CurPtr + (uint64_t)ByteCount;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)SourceCharPtrUc, &UpdatedPtr, sizeof(UpdatedPtr));
    return OutCh;
}

#pragma pack(push, 8)
struct RtlStartStopEntry {
    uint64_t FlagMask;      // +0x00: bit mask tested in *StateFlagsPtr
    uint64_t StartRoutine;  // +0x08: NTSTATUS (*)(void)
    uint64_t StopRoutine;   // +0x10: void (*)(void)
};
#pragma pack(pop)
static_assert(sizeof(RtlStartStopEntry) == 24, "RtlStartStopEntry must be 24 bytes");

void h_RtlInvokeStopRoutines(uint64_t TableUc, uint32_t Count, uint64_t StateFlagsPtrUc) {
    if (!TableUc || !StateFlagsPtrUc || Count == 0 || Count > kMaxStartRoutines) return;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return;

    RtlStartStopEntry Entries[kMaxStartRoutines] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, TableUc, Entries, (size_t)Count * sizeof(RtlStartStopEntry)))
        return;

    for (uint32_t I = Count; I > 0; --I) {
        if (KevlarGlobal::StopRequested) break;
        const RtlStartStopEntry& E = Entries[I - 1u];
        uint64_t CurFlags = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, StateFlagsPtrUc, &CurFlags, sizeof(CurFlags)))
            break;
        if ((CurFlags & E.FlagMask) != 0 && E.StopRoutine != 0) {
            UnicornEmu::InvokeGuestFunction(E.StopRoutine, 0, 0, 0, 0, 0, nullptr, 0);
        }
    }
}

NTSTATUS h_RtlInvokeStartRoutines(uint64_t TableUc, uint32_t Count, uint64_t StateFlagsPtrUc) {
    bool LogOnce = false;
    {
        std::lock_guard<std::mutex> Guard(gLogMu);
        if (!gLoggedStartRoutinesEntry) {
            gLoggedStartRoutinesEntry = true;
            LogOnce = true;
        }
    }
    if (LogOnce) {
        Logger::Log("{GRY}\tRtlInvokeStartRoutines: table=0x%llx count=%u state=0x%llx{RESET}\n",
            TableUc, Count, StateFlagsPtrUc);
    }

    if (Count == 0) return STATUS_SUCCESS;
    if (!TableUc || !StateFlagsPtrUc || Count > kMaxStartRoutines) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;

    RtlStartStopEntry Entries[kMaxStartRoutines] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, TableUc, Entries, (size_t)Count * sizeof(RtlStartStopEntry)))
        return STATUS_INVALID_PARAMETER;

    for (uint32_t I = 0; I < Count; ++I) {
        if (KevlarGlobal::StopRequested) return STATUS_UNSUCCESSFUL;
        const RtlStartStopEntry& E = Entries[I];
        uint64_t CurFlags = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, StateFlagsPtrUc, &CurFlags, sizeof(CurFlags)))
            return STATUS_INVALID_PARAMETER;
        if ((CurFlags & E.FlagMask) != 0) continue;
        if (E.StartRoutine == 0) continue;

        uint64_t Ret = 0;
        if (!UnicornEmu::InvokeGuestFunction(E.StartRoutine, 0, 0, 0, 0, 0, &Ret, 0)) {
            h_RtlInvokeStopRoutines(TableUc, Count, StateFlagsPtrUc);
            return STATUS_UNSUCCESSFUL;
        }
        NTSTATUS St = (NTSTATUS)(uint32_t)Ret;
        if (St < 0) {
            h_RtlInvokeStopRoutines(TableUc, Count, StateFlagsPtrUc);
            return St;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlInitializeTimerWheel(
    uint64_t WheelUc,
    uint16_t NumSlots,
    uint16_t SlotShift,
    uint32_t Param4,
    uint32_t Param5) {
    (void)Param4;
    (void)Param5;
    if (!WheelUc || SlotShift < 1u || SlotShift > 0x4000u || NumSlots < 4u || NumSlots > 0x8000u)
        return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;

    const size_t TotalBytes = 0x38u + (size_t)NumSlots * 0x18u;
    std::vector<uint8_t> Buf(TotalBytes, 0u);
    const uint32_t TickVal = Param5 ? Param5 : 1u;
    const uint16_t MaxSlot = (uint16_t)(NumSlots - 1u);
    const uint16_t One = 1u;
    memcpy(Buf.data() + 0x00u, &TickVal, sizeof(TickVal));
    memcpy(Buf.data() + 0x04u, &TickVal, sizeof(TickVal));
    memcpy(Buf.data() + 0x18u, &MaxSlot, sizeof(MaxSlot));
    memcpy(Buf.data() + 0x1Au, &SlotShift, sizeof(SlotShift));
    memcpy(Buf.data() + 0x1Cu, &One, sizeof(One));
    memcpy(Buf.data() + 0x1Eu, &One, sizeof(One));
    for (uint32_t B = 0; B < (uint32_t)NumSlots; ++B) {
        const size_t Off = 0x38u + (size_t)B * 0x18u;
        const uint64_t SelfVa = WheelUc + (uint64_t)Off;
        memcpy(Buf.data() + Off, &SelfVa, sizeof(SelfVa));
        memcpy(Buf.data() + Off + 8u, &SelfVa, sizeof(SelfVa));
    }
    if (!UnicornMem::WriteGuestBytes(Uc, WheelUc, Buf.data(), Buf.size()))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

void h_RtlCleanupTimerWheel(uint64_t WheelUc) {
    (void)WheelUc;
}

bool ReadGuestWstrBounded(uc_engine* Uc, uint64_t Va, std::wstring& Out, size_t MaxChars = kMaxStateStrChars) {
    Out.clear();
    if (!Va) return false;
    uint16_t Buf[64];
    size_t Read = 0;
    while (Read < MaxChars) {
        size_t PageRemChars = (size_t)((0x1000ULL - (Va & 0xFFFULL)) / sizeof(uint16_t));
        size_t Want = (std::min)({ MaxChars - Read, PageRemChars > 0 ? PageRemChars : (size_t)1u, (size_t)64u });
        if (!UnicornMem::ReadGuestBytes(Uc, Va, Buf, Want * sizeof(uint16_t))) return false;
        for (size_t I = 0; I < Want; ++I) {
            if (Buf[I] == 0) return true;
            Out.push_back((wchar_t)Buf[I]);
        }
        Read += Want;
        Va += Want * sizeof(uint16_t);
    }
    return true;
}

bool TryReadVregString(const std::wstring& NtKeyPath, const wchar_t* ValueName, std::wstring& OutVal) {
    OutVal.clear();
    std::wstring LocalPath = VirtualReg::NtRegPathToLocalW(NtKeyPath.c_str());
    if (LocalPath.empty()) return false;
    if (VirtualReg::IsKeyDeleted(LocalPath) || VirtualReg::IsValueDeleted(LocalPath, ValueName))
        return false;
    ULONG Type = 0, Bytes = 0;
    if (!VirtualReg::ReadValueRaw(LocalPath, ValueName, &Type, nullptr, 0, &Bytes))
        return false;
    if (Type != REG_SZ && Type != REG_EXPAND_SZ) return false;
    if (Bytes == 0) {
        OutVal.clear();
        return true;
    }
    std::vector<uint8_t> Data(Bytes + 2u, 0);
    if (!VirtualReg::ReadValueRaw(LocalPath, ValueName, &Type, Data.data(), Bytes, &Bytes))
        return false;
    const wchar_t* W = (const wchar_t*)Data.data();
    size_t MaxLen = Bytes / sizeof(wchar_t);
    OutVal.assign(W, wcsnlen(W, MaxLen));
    return true;
}

NTSTATUS h_RtlGetPersistedStateLocation(
    PCWSTR SourceIDUc,
    PCWSTR CustomValueUc,
    PCWSTR DefaultPathUc,
    ULONG InformationType,
    PWSTR TargetPathBufferUc,
    ULONG BufferLengthIn,
    PULONG BufferLengthOutUc) {
    if (!SourceIDUc) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = CurrentUc();

    std::wstring SourceId, CustomValue, DefaultPath;
    if (!ReadGuestWstrBounded(Uc, (uint64_t)SourceIDUc, SourceId) || SourceId.empty())
        return STATUS_INVALID_PARAMETER;
    if (CustomValueUc) ReadGuestWstrBounded(Uc, (uint64_t)CustomValueUc, CustomValue);
    if (DefaultPathUc) ReadGuestWstrBounded(Uc, (uint64_t)DefaultPathUc, DefaultPath);

    const wchar_t* SubDir = (InformationType == 1u) ? L"Files" : L"Keys";
    std::wstring KeyPath = std::wstring(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\StateSeparation\\RedirectionMap\\")
        + SubDir + L"\\" + SourceId;

    std::wstring Resolved;
    const wchar_t* PrimaryVal = CustomValue.empty() ? L"TargetPath" : CustomValue.c_str();
    bool Found = TryReadVregString(KeyPath, PrimaryVal, Resolved);
    if (!Found && CustomValue.empty()) {
        Found = TryReadVregString(KeyPath, L"", Resolved);
    }
    if (!Found) {
        if (!DefaultPath.empty()) {
            Resolved = DefaultPath;
        } else {
            return kStatusObjectNameNotFound;
        }
    }

    ULONG RequiredBytes = (ULONG)((Resolved.size() + 1u) * sizeof(wchar_t));
    if (BufferLengthOutUc) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BufferLengthOutUc, &RequiredBytes, sizeof(RequiredBytes));
    }
    if (BufferLengthIn < RequiredBytes) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!TargetPathBufferUc) return STATUS_INVALID_PARAMETER;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)TargetPathBufferUc, Resolved.c_str(), RequiredBytes))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

void h_RtlLogUnexpectedCodepath(PVOID Param) {
    uint64_t Key = (uint64_t)Param;
    if (!Key) Key = KevlarCurrentCallerRva();
    bool ShouldLog = false;
    {
        std::lock_guard<std::mutex> Guard(gLogMu);
        if (gLoggedCodepaths.size() < kMaxUnexpectedLogs && gLoggedCodepaths.insert(Key).second) {
            ShouldLog = true;
        }
    }
    if (ShouldLog) {
        Logger::Log("{YEL}\tRtlLogUnexpectedCodepath: site=0x%llx{RESET}\n", Key);
    }
}

} // namespace

namespace RtlVerCrt {

void RegisterExports() {
    Provider::AddFuncImpl("VerSetConditionMask", h_VerSetConditionMask);
    Provider::AddFuncImpl("RtlVerifyVersionInfo", h_RtlVerifyVersionInfo);

    Provider::AddFuncImpl("RtlComputeCrc32", h_RtlComputeCrc32);
    Provider::AddFuncImpl("qsort", h_qsort);
    Provider::AddFuncImpl("bsearch", h_bsearch);
    Provider::AddFuncImpl("wcsnlen", h_wcsnlen);
    Provider::AddFuncImpl("strnlen", h_strnlen);
    Provider::AddFuncImpl("RtlAnsiCharToUnicodeChar", h_RtlAnsiCharToUnicodeChar);
    Provider::AddFuncImpl("RtlInvokeStartRoutines", h_RtlInvokeStartRoutines);
    Provider::AddFuncImpl("NETIO.SYS!RtlInvokeStartRoutines", h_RtlInvokeStartRoutines);
    Provider::AddFuncImpl("RtlInvokeStopRoutines", h_RtlInvokeStopRoutines);
    Provider::AddFuncImpl("NETIO.SYS!RtlInvokeStopRoutines", h_RtlInvokeStopRoutines);
    Provider::AddFuncImpl("RtlInitializeTimerWheel", h_RtlInitializeTimerWheel);
    Provider::AddFuncImpl("NETIO.SYS!RtlInitializeTimerWheel", h_RtlInitializeTimerWheel);
    Provider::AddFuncImpl("RtlCleanupTimerWheel", h_RtlCleanupTimerWheel);
    Provider::AddFuncImpl("NETIO.SYS!RtlCleanupTimerWheel", h_RtlCleanupTimerWheel);
    Provider::AddFuncImpl("RtlGetPersistedStateLocation", h_RtlGetPersistedStateLocation);
    Provider::AddFuncImpl("RtlLogUnexpectedCodepath", h_RtlLogUnexpectedCodepath);
}

void ResetAll() {
    std::lock_guard<std::mutex> Guard(gLogMu);
    gLoggedCodepaths.clear();
    gLoggedStartRoutinesEntry = false;
}

} // namespace RtlVerCrt
