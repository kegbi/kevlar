#include "include/common.h"
#include "ex_pool.h"
#include "ex_sync.h"

namespace {
uint64_t GetLookasideDefaultAllocSentinel() {
    static uint64_t sAllocSentinel = 0;
    if (!sAllocSentinel) {
        sAllocSentinel = UnicornEmu::AllocateSentinel("ExAllocatePoolWithTag", (PVOID)hM_AllocPoolTag);
    }
    return sAllocSentinel;
}

uint64_t GetLookasideDefaultFreeSentinel() {
    static uint64_t sFreeSentinel = 0;
    if (!sFreeSentinel) {
        sFreeSentinel = UnicornEmu::AllocateSentinel("ExFreePool", (PVOID)h_DeAllocPool);
    }
    return sFreeSentinel;
}

#pragma pack(push, 1)
struct KevlarGeneralLookasideLayout {
    SLIST_HEADER ListHead;   // +0x00 (16B)
    USHORT Depth;            // +0x10
    USHORT MaximumDepth;     // +0x12
    ULONG TotalAllocates;    // +0x14
    ULONG AllocateMisses;    // +0x18
    ULONG TotalFrees;        // +0x1C
    ULONG FreeMisses;        // +0x20
    uint32_t Type;           // +0x24
    ULONG Tag;               // +0x28
    ULONG Size;              // +0x2C
    uint64_t Allocate;       // +0x30
    uint64_t Free;           // +0x38
    LIST_ENTRY ListEntry;    // +0x40 (16B)
    ULONG LastTotalAllocates;// +0x50
    ULONG LastAllocateMisses;// +0x54
    ULONG Future[2];         // +0x58..0x5F
};
#pragma pack(pop)
static_assert(sizeof(KevlarGeneralLookasideLayout) == 0x60, "GENERAL_LOOKASIDE prefix must be 0x60 bytes");

void InitLookasideCommon(PVOID Lookaside, PVOID Allocate, PVOID Free, uint32_t PoolType, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth) {
    if (!Lookaside) return;
    auto* HostL = (KevlarGeneralLookasideLayout*)UcPtr((uint8_t*)Lookaside);
    if (!HostL) return;

    memset(HostL, 0, sizeof(KevlarGeneralLookasideLayout));
    h_RtlInitializeSListHead((PSLIST_HEADER)Lookaside);

    HostL->Depth = 4;
    HostL->MaximumDepth = (Depth != 0) ? Depth : 256;
    HostL->Type = PoolType | (Flags & ~0x7u);
    HostL->Tag = Tag ? Tag : 'kLsL';
    HostL->Size = (ULONG)(Size > 0 ? Size : 16);
    HostL->Allocate = Allocate ? (uint64_t)Allocate : GetLookasideDefaultAllocSentinel();
    HostL->Free = Free ? (uint64_t)Free : GetLookasideDefaultFreeSentinel();

    uint64_t ListEntryUc = (uint64_t)Lookaside + offsetof(KevlarGeneralLookasideLayout, ListEntry);
    HostL->ListEntry.Flink = (PLIST_ENTRY)ListEntryUc;
    HostL->ListEntry.Blink = (PLIST_ENTRY)ListEntryUc;

    char TagStr[5] = {};
    memcpy(TagStr, &HostL->Tag, 4);
    Logger::Log("{GRN}\tInitLookasideList: list=%p type=%u size=0x%x tag='%s' alloc=0x%llx free=0x%llx{RESET}\n",
        Lookaside, HostL->Type, HostL->Size, TagStr, HostL->Allocate, HostL->Free);
}

void DeleteLookasideCommon(PVOID Lookaside) {
    if (!Lookaside) return;
    auto* HostL = (KevlarGeneralLookasideLayout*)UcPtr((uint8_t*)Lookaside);
    if (!HostL) return;
    uint64_t DefaultFree = GetLookasideDefaultFreeSentinel();
    for (int Guard = 0; Guard < 4096; Guard++) {
        _SLIST_ENTRY* Entry = h_ExpInterlockedPopEntrySList((PSLIST_HEADER)Lookaside);
        if (!Entry) break;
        if ((HostL->Free == DefaultFree || HostL->Free == 0) && UnicornMem::IsTracked((uint64_t)Entry)) {
            h_DeAllocPool((uintptr_t)Entry);
        }
    }
    h_ExpInterlockedFlushSList((PSLIST_HEADER)Lookaside);
}
} // namespace

void* hM_AllocPoolTag(uint32_t pooltype, size_t size, ULONG tag) {
    (void)pooltype;
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), size, tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        char TagStr[5] = {};
        memcpy(TagStr, &tag, 4);
        Logger::Log("{RED}ExAllocatePoolWithTag EXCEPTION 0x%08x: size=0x%llx tag='%s'{RESET}\n",
            GetExceptionCode(), (uint64_t)size, TagStr);
        return nullptr;
    }
}

void* hM_AllocPool(uint32_t pooltype, size_t size) {
    (void)pooltype;
    __try {
        return (void*)UnicornMem::AllocatePool(UnicornThread::GetCurrentEngine(), size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool EXCEPTION 0x%08x: size=0x%llx{RESET}\n",
            GetExceptionCode(), (uint64_t)size);
        return nullptr;
    }
}

void h_DeAllocPoolTag(uintptr_t ptr, ULONG tag) {
    (void)tag;
    if (!ptr) return;
    UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)ptr);
}

void h_DeAllocPool(uintptr_t ptr) {
    if (!ptr) return;
    UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)ptr);
}

void* h_ExAllocatePool2(uint64_t Flags, size_t NumberOfBytes, ULONG Tag) {
    (void)Flags;
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), NumberOfBytes, Tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool2 EXCEPTION 0x%08x: size=0x%llx{RESET}\n",
            GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

void* h_ExAllocatePool3(uint64_t Flags, size_t NumberOfBytes, ULONG Tag, PVOID ExtendedParameters, ULONG ExtendedParametersCount) {
    (void)Flags; (void)ExtendedParameters; (void)ExtendedParametersCount;
    __try {
        return (void*)UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), NumberOfBytes, Tag);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePool3 EXCEPTION 0x%08x: size=0x%llx{RESET}\n",
            GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

PVOID h_ExAllocatePoolZero(uint32_t PoolType, size_t NumberOfBytes) {
    (void)PoolType;
    __try {
        return (void*)UnicornMem::AllocatePool(UnicornThread::GetCurrentEngine(), NumberOfBytes);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}ExAllocatePoolZero EXCEPTION 0x%08x: size=0x%llx{RESET}\n",
            GetExceptionCode(), (uint64_t)NumberOfBytes);
        return nullptr;
    }
}

PVOID h_ExAllocatePoolWithQuotaTag(uint32_t PoolType, SIZE_T NumberOfBytes, ULONG Tag) {
    return hM_AllocPoolTag(PoolType & ~0x8u, NumberOfBytes, Tag);
}

PVOID h_ExAllocatePoolWithQuota(uint32_t PoolType, SIZE_T NumberOfBytes) {
    return hM_AllocPool(PoolType & ~0x8u, NumberOfBytes);
}

void h_ExInitializeNPagedLookasideList(PVOID Lookaside, PVOID Allocate, PVOID Free, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth) {
    InitLookasideCommon(Lookaside, Allocate, Free, 0 /* NonPagedPool */, Flags, Size, Tag, Depth);
}

void h_ExInitializePagedLookasideList(PVOID Lookaside, PVOID Allocate, PVOID Free, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth) {
    InitLookasideCommon(Lookaside, Allocate, Free, 1 /* PagedPool */, Flags, Size, Tag, Depth);
}

void h_ExDeleteNPagedLookasideList(PVOID Lookaside) {
    DeleteLookasideCommon(Lookaside);
}

void h_ExDeletePagedLookasideList(PVOID Lookaside) {
    DeleteLookasideCommon(Lookaside);
}

NTSTATUS h_ExInitializeLookasideListEx(PVOID Lookaside, PVOID AllocateEx, PVOID FreeEx, uint32_t PoolType, ULONG Flags, SIZE_T Size, ULONG Tag, USHORT Depth) {
    if (!Lookaside || Size == 0) return STATUS_INVALID_PARAMETER;
    InitLookasideCommon(Lookaside, AllocateEx, FreeEx, PoolType, Flags, Size, Tag, Depth);
    return STATUS_SUCCESS;
}

void h_ExDeleteLookasideListEx(PVOID Lookaside) {
    DeleteLookasideCommon(Lookaside);
}

PVOID h_ExAllocateFromNPagedLookasideList(PVOID Lookaside) {
    if (!Lookaside) return nullptr;
    auto* HostL = (KevlarGeneralLookasideLayout*)UcPtr((uint8_t*)Lookaside);
    if (!HostL) return nullptr;
    HostL->TotalAllocates++;
    _SLIST_ENTRY* Entry = h_ExpInterlockedPopEntrySList((PSLIST_HEADER)Lookaside);
    if (Entry) return Entry;
    HostL->AllocateMisses++;
    return hM_AllocPoolTag(HostL->Type, HostL->Size ? HostL->Size : 64, HostL->Tag);
}

void h_ExFreeToNPagedLookasideList(PVOID Lookaside, PVOID Entry) {
    if (!Lookaside || !Entry) return;
    auto* HostL = (KevlarGeneralLookasideLayout*)UcPtr((uint8_t*)Lookaside);
    if (!HostL) return;
    HostL->TotalFrees++;
    if (h_ExQueryDepthSList((PSLIST_HEADER)Lookaside) >= HostL->Depth) {
        HostL->FreeMisses++;
        if (UnicornMem::IsTracked((uint64_t)Entry)) {
            h_DeAllocPool((uintptr_t)Entry);
        }
        return;
    }
    h_ExpInterlockedPushEntrySList((PSLIST_HEADER)Lookaside, (_SLIST_ENTRY*)Entry);
}

PVOID h_ExAllocateFromPagedLookasideList(PVOID Lookaside) {
    return h_ExAllocateFromNPagedLookasideList(Lookaside);
}

void h_ExFreeToPagedLookasideList(PVOID Lookaside, PVOID Entry) {
    h_ExFreeToNPagedLookasideList(Lookaside, Entry);
}
