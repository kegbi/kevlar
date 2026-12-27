#include "include/common.h"
#include "api/wdf/wdf_loader.h"
#include "api/wdf/wdf_func_enum.h"
#include "core/memory/unicorn_memory.h"
#include "core/registry/virtual_fs.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include "api/io/io_device.h"
#include "api/ke/ke_event.h"
#include "api/ke/ke_sync.h"
#include "api/ke/ke_timer.h"
#include "core/exec/unicorn_engine.h"
#include "include/ntoskrnl_struct.h"

namespace {

constexpr NTSTATUS kStatusBufferOverflow = (NTSTATUS)0x80000005L;
constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusObjectNameNotFound = (NTSTATUS)0xC0000034L;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusObjectTypeMismatch = (NTSTATUS)0xC0000024L;

// ---------- Collections ----------

NTSTATUS h_WdfCollectionCreate(uint64_t Globals, uint64_t AttrsVa, uint64_t OutVa) {
    if (!OutVa) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(WdfInternal::WdfObjKind::Collection, Globals, AttrsVa, 0, &St);
    if (St < 0) return St;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutVa, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

uint32_t h_WdfCollectionGetCount(uint64_t Globals, uint64_t Coll) {
    (void)Globals;
    uint32_t Count = 0;
    WdfInternal::AccessObjectConst(Coll, [&](const WdfInternal::WdfObjectRecord& Rec) {
        Count = (uint32_t)Rec.CollectionItems.size();
    });
    return Count;
}

NTSTATUS h_WdfCollectionAdd(uint64_t Globals, uint64_t Coll, uint64_t Obj) {
    (void)Globals;
    if (!Coll || !Obj) return STATUS_INVALID_PARAMETER;
    bool Added = false;
    WdfInternal::AccessObject(Coll, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.CollectionItems.push_back(Obj);
        Added = true;
    });
    if (!Added) return STATUS_INVALID_HANDLE;
    WdfInternal::ReferenceObject(Obj);
    return STATUS_SUCCESS;
}

void h_WdfCollectionRemove(uint64_t Globals, uint64_t Coll, uint64_t Obj) {
    (void)Globals;
    bool Removed = false;
    WdfInternal::AccessObject(Coll, [&](WdfInternal::WdfObjectRecord& Rec) {
        auto& V = Rec.CollectionItems;
        auto It = std::find(V.begin(), V.end(), Obj);
        if (It != V.end()) {
            V.erase(It);
            Removed = true;
        }
    });
    if (Removed) WdfInternal::DereferenceObject(Obj);
}

void h_WdfCollectionRemoveItem(uint64_t Globals, uint64_t Coll, uint32_t Index) {
    (void)Globals;
    uint64_t Removed = 0;
    WdfInternal::AccessObject(Coll, [&](WdfInternal::WdfObjectRecord& Rec) {
        if (Index < Rec.CollectionItems.size()) {
            Removed = Rec.CollectionItems[Index];
            Rec.CollectionItems.erase(Rec.CollectionItems.begin() + Index);
        }
    });
    if (Removed) WdfInternal::DereferenceObject(Removed);
}

uint64_t h_WdfCollectionGetItem(uint64_t Globals, uint64_t Coll, uint32_t Index) {
    (void)Globals;
    uint64_t Item = 0;
    WdfInternal::AccessObjectConst(Coll, [&](const WdfInternal::WdfObjectRecord& Rec) {
        if (Index < Rec.CollectionItems.size()) Item = Rec.CollectionItems[Index];
    });
    return Item;
}

uint64_t h_WdfCollectionGetFirstItem(uint64_t Globals, uint64_t Coll) {
    (void)Globals;
    uint64_t Item = 0;
    WdfInternal::AccessObjectConst(Coll, [&](const WdfInternal::WdfObjectRecord& Rec) {
        if (!Rec.CollectionItems.empty()) Item = Rec.CollectionItems.front();
    });
    return Item;
}

uint64_t h_WdfCollectionGetLastItem(uint64_t Globals, uint64_t Coll) {
    (void)Globals;
    uint64_t Item = 0;
    WdfInternal::AccessObjectConst(Coll, [&](const WdfInternal::WdfObjectRecord& Rec) {
        if (!Rec.CollectionItems.empty()) Item = Rec.CollectionItems.back();
    });
    return Item;
}

// ---------- Strings ----------

NTSTATUS h_WdfStringCreate(uint64_t Globals, uint64_t UsVa, uint64_t AttrsVa, uint64_t OutVa) {
    if (!OutVa) return STATUS_INVALID_PARAMETER;
    std::wstring Text;
    if (UsVa && !WdfInternal::ReadUnicodeString(UsVa, Text)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t BufUc = 0;
    uint64_t StrUsUc = WdfInternal::AllocGuestUnicodeString(Uc, Text, BufUc);
    if (!StrUsUc) return kStatusInsufficientResources;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::String, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.StrText = Text;
            Rec.StrUsUc = StrUsUc;
            Rec.StrBufUc = BufUc;
        });
    if (St < 0 || !H) {
        WdfInternal::SafeFreePool(Uc, BufUc);
        WdfInternal::SafeFreePool(Uc, StrUsUc);
        return St < 0 ? St : kStatusInsufficientResources;
    }
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

void h_WdfStringGetUnicodeString(uint64_t Globals, uint64_t StringObj, uint64_t OutUsVa) {
    (void)Globals;
    if (!OutUsVa) return;
    uint64_t StrUsUc = 0;
    WdfInternal::AccessObjectConst(StringObj, [&](const WdfInternal::WdfObjectRecord& Rec) {
        StrUsUc = Rec.StrUsUc;
    });
    if (!StrUsUc) return;
    uc_engine* Uc = WdfInternal::CurrentUc();
    UNICODE_STRING Us{};
    if (UnicornMem::ReadGuestBytes(Uc, StrUsUc, &Us, sizeof(Us))) {
        UnicornMem::WriteGuestBytes(Uc, OutUsVa, &Us, sizeof(Us));
    }
}

// ---------- Memory ----------

NTSTATUS h_WdfMemoryCreate(
    uint64_t Globals, uint64_t AttrsVa, uint32_t PoolType, uint32_t PoolTag,
    uint64_t BufferSize, uint64_t MemoryOutVa, uint64_t BufferOutVa) {
    (void)PoolType; (void)PoolTag;
    if (!MemoryOutVa || BufferSize == 0) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t BufUc = UnicornMem::AllocateVariable(Uc, BufferSize, "WdfMemoryBuf");
    if (!BufUc) return kStatusInsufficientResources;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Memory, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.MemBufUc = BufUc;
            Rec.MemSize = BufferSize;
            Rec.MemOwnsBuf = 1;
        });
    if (St < 0 || !H) {
        WdfInternal::SafeFreePool(Uc, BufUc);
        return St < 0 ? St : kStatusInsufficientResources;
    }
    if (BufferOutVa) UnicornMem::WriteGuestBytes(Uc, BufferOutVa, &BufUc, sizeof(BufUc));
    return UnicornMem::WriteGuestBytes(Uc, MemoryOutVa, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_WdfMemoryCreatePreallocated(
    uint64_t Globals, uint64_t AttrsVa, uint64_t BufferUc, uint64_t BufferSize, uint64_t MemoryOutVa) {
    if (!MemoryOutVa || !BufferUc) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Memory, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.MemBufUc = BufferUc;
            Rec.MemSize = BufferSize;
            Rec.MemOwnsBuf = 0;
        });
    if (St < 0 || !H) return St < 0 ? St : kStatusInsufficientResources;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), MemoryOutVa, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

uint64_t h_WdfMemoryGetBuffer(uint64_t Globals, uint64_t Memory, uint64_t OutSizeVa) {
    (void)Globals;
    uint64_t BufUc = 0, Sz = 0;
    WdfInternal::AccessObjectConst(Memory, [&](const WdfInternal::WdfObjectRecord& Rec) {
        BufUc = Rec.MemBufUc;
        Sz = Rec.MemSize;
    });
    if (OutSizeVa) UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutSizeVa, &Sz, sizeof(Sz));
    return BufUc;
}

NTSTATUS h_WdfMemoryCopyFromBuffer(
    uint64_t Globals, uint64_t DstMemory, uint64_t DstOffset, uint64_t SrcBufVa, uint64_t NumBytes) {
    (void)Globals;
    uint64_t BufUc = 0, Sz = 0;
    if (!WdfInternal::AccessObjectConst(DstMemory, [&](const WdfInternal::WdfObjectRecord& Rec) {
            BufUc = Rec.MemBufUc; Sz = Rec.MemSize;
        })) return STATUS_INVALID_HANDLE;
    if (DstOffset > Sz || NumBytes > Sz - DstOffset) return kStatusBufferTooSmall;
    if (NumBytes == 0) return STATUS_SUCCESS;
    std::vector<uint8_t> Tmp((size_t)NumBytes);
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!UnicornMem::ReadGuestBytes(Uc, SrcBufVa, Tmp.data(), Tmp.size())) return STATUS_INVALID_PARAMETER;
    return UnicornMem::WriteGuestBytes(Uc, BufUc + DstOffset, Tmp.data(), Tmp.size())
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_WdfMemoryCopyToBuffer(
    uint64_t Globals, uint64_t SrcMemory, uint64_t SrcOffset, uint64_t DstBufVa, uint64_t NumBytes) {
    (void)Globals;
    uint64_t BufUc = 0, Sz = 0;
    if (!WdfInternal::AccessObjectConst(SrcMemory, [&](const WdfInternal::WdfObjectRecord& Rec) {
            BufUc = Rec.MemBufUc; Sz = Rec.MemSize;
        })) return STATUS_INVALID_HANDLE;
    if (SrcOffset > Sz || NumBytes > Sz - SrcOffset) return kStatusBufferTooSmall;
    if (NumBytes == 0) return STATUS_SUCCESS;
    std::vector<uint8_t> Tmp((size_t)NumBytes);
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!UnicornMem::ReadGuestBytes(Uc, BufUc + SrcOffset, Tmp.data(), Tmp.size())) return STATUS_INVALID_PARAMETER;
    return UnicornMem::WriteGuestBytes(Uc, DstBufVa, Tmp.data(), Tmp.size())
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Registry ----------

std::wstring ResolveWdfKeyPath(uint64_t ParentKey, const std::wstring& SubKey) {
    if (ParentKey == 0) return SubKey;
    std::wstring Base;
    WdfInternal::AccessObjectConst(ParentKey, [&](const WdfInternal::WdfObjectRecord& Rec) { Base = Rec.RegKeyPath; });
    if (Base.empty()) return SubKey;
    if (SubKey.empty()) return Base;
    if (Base.back() == L'\\') return Base + SubKey;
    return Base + L"\\" + SubKey;
}

NTSTATUS OpenOrCreateWdfRegKey(
    uint64_t Globals, uint64_t ParentKey, uint64_t KeyNameUsVa, uint64_t AttrsVa, uint64_t OutKeyVa, bool Create) {
    if (!OutKeyVa) return STATUS_INVALID_PARAMETER;
    std::wstring Sub;
    if (KeyNameUsVa && !WdfInternal::ReadUnicodeString(KeyNameUsVa, Sub)) return STATUS_INVALID_PARAMETER;
    std::wstring FullPath = ResolveWdfKeyPath(ParentKey, Sub);
    if (FullPath.empty()) return STATUS_INVALID_PARAMETER;
    std::wstring Local = VirtualReg::NtRegPathToLocalW(FullPath.c_str());
    if (Local.empty()) return kStatusObjectNameNotFound;
    if (Create) {
        std::error_code Ec;
        std::filesystem::create_directories(VirtualReg::ToLongFsPathW(Local), Ec);
    } else if (!VirtualReg::KeyExistsLocally(Local)) {
        return kStatusObjectNameNotFound;
    }
    HANDLE VKey = VRegHandleManager::AllocateHandle(Local);
    if (!VKey) return kStatusInsufficientResources;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t KeyH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::RegistryKey, Globals, AttrsVa, ParentKey, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.RegKeyHandle = (uint64_t)(uintptr_t)VKey;
            Rec.RegKeyPath = FullPath;
        });
    if (St < 0 || !KeyH) { VRegHandleManager::FreeHandle(VKey); return kStatusInsufficientResources; }
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutKeyVa, &KeyH, sizeof(KeyH))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_WdfRegistryOpenKey(uint64_t Globals, uint64_t ParentKey, uint64_t KeyNameUsVa, uint32_t Access, uint64_t AttrsVa, uint64_t OutKeyVa) {
    (void)Access;
    return OpenOrCreateWdfRegKey(Globals, ParentKey, KeyNameUsVa, AttrsVa, OutKeyVa, false);
}

NTSTATUS h_WdfRegistryCreateKey(
    uint64_t Globals, uint64_t ParentKey, uint64_t KeyNameUsVa, uint32_t Access, uint32_t CreateOpts,
    uint64_t DispositionVa, uint64_t AttrsVa, uint64_t OutKeyVa) {
    (void)Access; (void)CreateOpts;
    NTSTATUS St = OpenOrCreateWdfRegKey(Globals, ParentKey, KeyNameUsVa, AttrsVa, OutKeyVa, true);
    if (St >= 0 && DispositionVa) {
        uint32_t Disp = 1; // REG_CREATED_NEW_KEY
        UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), DispositionVa, &Disp, sizeof(Disp));
    }
    return St;
}

void h_WdfRegistryClose(uint64_t Globals, uint64_t Key) {
    (void)Globals;
    if (Key) WdfInternal::DeleteObjectTree(Key, true);
}

bool GetVRegLocalPath(uint64_t Key, std::wstring& OutLocal) {
    OutLocal.clear();
    uint64_t H = 0;
    WdfInternal::AccessObjectConst(Key, [&](const WdfInternal::WdfObjectRecord& Rec) { H = Rec.RegKeyHandle; });
    if (!H) return false;
    HANDLE VKey = (HANDLE)(uintptr_t)H;
    if (!VRegHandleManager::IsVRegHandle(VKey)) return false;
    OutLocal = VRegHandleManager::GetPath(VKey);
    return !OutLocal.empty();
}

NTSTATUS h_WdfRegistryAssignValue(
    uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint32_t Type, uint32_t Len, uint64_t DataVa) {
    (void)Globals;
    std::wstring Local, Name;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Data(Len);
    if (Len > 0 && !UnicornMem::ReadGuestBytes(WdfInternal::CurrentUc(), DataVa, Data.data(), Len)) {
        return STATUS_INVALID_PARAMETER;
    }
    return VirtualReg::WriteValueToFile(Local, Name.c_str(), Type, Data.data(), Len)
        ? STATUS_SUCCESS : (NTSTATUS)0xC0000001L;
}

NTSTATUS h_WdfRegistryQueryValue(
    uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint32_t Len, uint64_t DataVa, uint64_t LenQueriedVa, uint64_t TypeVa) {
    (void)Globals;
    std::wstring Local, Name;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    ULONG OutType = 0, OutSz = 0;
    std::vector<uint8_t> Buf(Len ? Len : 1);
    bool Ok = VirtualReg::ReadValueRaw(Local, Name.c_str(), &OutType, Len ? Buf.data() : nullptr, Len, &OutSz);
    if (!Ok && OutSz == 0) return kStatusObjectNameNotFound;
    if (LenQueriedVa) UnicornMem::WriteGuestBytes(Uc, LenQueriedVa, &OutSz, sizeof(OutSz));
    if (TypeVa) UnicornMem::WriteGuestBytes(Uc, TypeVa, &OutType, sizeof(OutType));
    if (!Ok) return kStatusBufferOverflow;
    if (OutSz > 0 && DataVa) UnicornMem::WriteGuestBytes(Uc, DataVa, Buf.data(), OutSz);
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfRegistryAssignULong(uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint32_t Value) {
    (void)Globals;
    std::wstring Local, Name;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    return VirtualReg::WriteValueToFile(Local, Name.c_str(), REG_DWORD, &Value, sizeof(Value))
        ? STATUS_SUCCESS : (NTSTATUS)0xC0000001L;
}

NTSTATUS h_WdfRegistryQueryULong(uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint64_t OutValVa) {
    (void)Globals;
    if (!OutValVa) return STATUS_INVALID_PARAMETER;
    std::wstring Local, Name;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    ULONG Type = 0, OutSz = 0;
    uint32_t Val = 0;
    if (!VirtualReg::ReadValueRaw(Local, Name.c_str(), &Type, &Val, sizeof(Val), &OutSz)) return kStatusObjectNameNotFound;
    if (Type != REG_DWORD && OutSz < sizeof(Val)) return kStatusObjectTypeMismatch;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutValVa, &Val, sizeof(Val))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_WdfRegistryAssignUnicodeString(uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint64_t ValueUsVa) {
    (void)Globals;
    std::wstring Local, Name, Val;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    if (!ValueUsVa || !WdfInternal::ReadUnicodeString(ValueUsVa, Val)) return STATUS_INVALID_PARAMETER;
    uint32_t Bytes = (uint32_t)((Val.size() + 1) * sizeof(wchar_t));
    return VirtualReg::WriteValueToFile(Local, Name.c_str(), REG_SZ, Val.c_str(), Bytes)
        ? STATUS_SUCCESS : (NTSTATUS)0xC0000001L;
}

NTSTATUS h_WdfRegistryQueryUnicodeString(uint64_t Globals, uint64_t Key, uint64_t ValNameUsVa, uint64_t LenQueriedVa, uint64_t OutUsVa) {
    (void)Globals;
    std::wstring Local, Name;
    if (!GetVRegLocalPath(Key, Local)) return STATUS_INVALID_HANDLE;
    if (!ValNameUsVa || !WdfInternal::ReadUnicodeString(ValNameUsVa, Name)) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    ULONG Type = 0, OutSz = 0;
    wchar_t Buf[512] = {};
    if (!VirtualReg::ReadValueRaw(Local, Name.c_str(), &Type, Buf, sizeof(Buf) - sizeof(wchar_t), &OutSz)) {
        return OutSz > 0 ? kStatusBufferOverflow : kStatusObjectNameNotFound;
    }
    if (LenQueriedVa) UnicornMem::WriteGuestBytes(Uc, LenQueriedVa, &OutSz, sizeof(OutSz));
    std::wstring Val(Buf);
    return (OutUsVa && !WdfInternal::WriteGuestUnicodeString(Uc, OutUsVa, Val))
        ? kStatusBufferOverflow : STATUS_SUCCESS;
}


struct WDF_CALLBACK_CONFIG_X64 {
    uint32_t Size;
    uint32_t Pad0;
    uint64_t EvtCallback;
    uint32_t PeriodMs;
    uint8_t AutomaticSerialization;
};

struct WDF_MEMORY_DESCRIPTOR_X64 {
    uint32_t Type; // 1=Buffer, 2=Mdl, 3=Handle
    uint32_t Pad0;
    uint64_t Ptr;
    uint32_t Length;
    uint32_t Pad1;
};

uint64_t gTimerDpcSentinel = 0;
uint64_t gDpcTrampSentinel = 0;
uint64_t gWorkItemTrampSentinel = 0;

void TimerDpcTrampoline(uint64_t Dpc, uint64_t TimerHandle, uint64_t Arg1, uint64_t Arg2) {
    (void)Dpc; (void)Arg1; (void)Arg2;
    uint64_t Cb = 0;
    WdfInternal::AccessObjectConst(TimerHandle, [&](const WdfInternal::WdfObjectRecord& Rec) { Cb = Rec.SyncCallbackUc; });
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, TimerHandle, 0, 0, 0, 1, nullptr, 2);
}

void DpcTrampoline(uint64_t Dpc, uint64_t DpcHandle, uint64_t Arg1, uint64_t Arg2) {
    (void)Dpc; (void)Arg1; (void)Arg2;
    uint64_t Cb = 0;
    WdfInternal::AccessObjectConst(DpcHandle, [&](const WdfInternal::WdfObjectRecord& Rec) { Cb = Rec.SyncCallbackUc; });
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, DpcHandle, 0, 0, 0, 1, nullptr, 2);
}

void WorkItemTrampoline(uint64_t DevObj, uint64_t WorkItemHandle) {
    (void)DevObj;
    uint64_t Cb = 0;
    HANDLE DoneEv = nullptr;
    WdfInternal::AccessObjectConst(WorkItemHandle, [&](const WdfInternal::WdfObjectRecord& Rec) {
        Cb = Rec.SyncCallbackUc;
        DoneEv = Rec.WorkItemDoneEvent;
    });
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, WorkItemHandle, 0, 0, 0, 1, nullptr, 0);
    if (DoneEv) SetEvent(DoneEv);
}

uint64_t EnsureTimerDpcSentinel() {
    if (!gTimerDpcSentinel) gTimerDpcSentinel = WdfInternal::AllocSlotSentinel("wdf!timer_dpc", (PVOID)&TimerDpcTrampoline);
    return gTimerDpcSentinel;
}
uint64_t EnsureDpcTrampSentinel() {
    if (!gDpcTrampSentinel) gDpcTrampSentinel = WdfInternal::AllocSlotSentinel("wdf!dpc_tramp", (PVOID)&DpcTrampoline);
    return gDpcTrampSentinel;
}
uint64_t EnsureWorkItemTrampSentinel() {
    if (!gWorkItemTrampSentinel) gWorkItemTrampSentinel = WdfInternal::AllocSlotSentinel("wdf!workitem_tramp", (PVOID)&WorkItemTrampoline);
    return gWorkItemTrampSentinel;
}

// ---------- Sync / Timer / DPC / WorkItem ----------

NTSTATUS h_WdfSpinLockCreate(uint64_t Globals, uint64_t AttrsVa, uint64_t OutVa) {
    if (!OutVa) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t LockUc = UnicornMem::AllocateVariable(Uc, 8, "WdfSpinLock");
    if (!LockUc) return kStatusInsufficientResources;
    h_KeInitializeSpinLock((PKSPIN_LOCK)LockUc);
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::SpinLock, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& R) { R.SyncObjUc = LockUc; });
    if (St < 0 || !H) { WdfInternal::SafeFreePool(Uc, LockUc); return kStatusInsufficientResources; }
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
void h_WdfSpinLockAcquire(uint64_t Globals, uint64_t LockH) {
    (void)Globals;
    uint64_t LockUc = 0;
    WdfInternal::AccessObjectConst(LockH, [&](const WdfInternal::WdfObjectRecord& R) { LockUc = R.SyncObjUc; });
    if (!LockUc) return;
    UCHAR OldIrql = h_KeAcquireSpinLockRaiseToDpc((PKSPIN_LOCK)LockUc);
    WdfInternal::AccessObject(LockH, [&](WdfInternal::WdfObjectRecord& R) { R.SavedIrql = OldIrql; });
}
void h_WdfSpinLockRelease(uint64_t Globals, uint64_t LockH) {
    (void)Globals;
    uint64_t LockUc = 0; UCHAR OldIrql = 0;
    WdfInternal::AccessObjectConst(LockH, [&](const WdfInternal::WdfObjectRecord& R) { LockUc = R.SyncObjUc; OldIrql = R.SavedIrql; });
    if (LockUc) h_KeReleaseSpinLock((PKSPIN_LOCK)LockUc, OldIrql);
}

NTSTATUS h_WdfWaitLockCreate(uint64_t Globals, uint64_t AttrsVa, uint64_t OutVa) {
    if (!OutVa) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t MutUc = UnicornMem::AllocateVariable(Uc, 0x40u /* _KMUTEX */, "WdfWaitLock");
    if (!MutUc) return kStatusInsufficientResources;
    h_KeInitializeMutex((PVOID)MutUc, 0);
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::WaitLock, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& R) { R.SyncObjUc = MutUc; });
    if (St < 0 || !H) { WdfInternal::SafeFreePool(Uc, MutUc); return kStatusInsufficientResources; }
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
NTSTATUS h_WdfWaitLockAcquire(uint64_t Globals, uint64_t LockH, uint64_t TimeoutVa) {
    (void)Globals;
    uint64_t MutUc = 0;
    WdfInternal::AccessObjectConst(LockH, [&](const WdfInternal::WdfObjectRecord& R) { MutUc = R.SyncObjUc; });
    return MutUc ? h_KeWaitForSingleObject((PVOID)MutUc, nullptr, nullptr, FALSE, (PLARGE_INTEGER)TimeoutVa) : STATUS_INVALID_HANDLE;
}
void h_WdfWaitLockRelease(uint64_t Globals, uint64_t LockH) {
    (void)Globals;
    uint64_t MutUc = 0;
    WdfInternal::AccessObjectConst(LockH, [&](const WdfInternal::WdfObjectRecord& R) { MutUc = R.SyncObjUc; });
    if (MutUc) h_KeReleaseMutex((PVOID)MutUc, FALSE);
}

NTSTATUS h_WdfTimerCreate(uint64_t Globals, uint64_t ConfigVa, uint64_t AttrsVa, uint64_t OutVa) {
    if (!ConfigVa || !OutVa) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    WDF_CALLBACK_CONFIG_X64 Cfg{};
    UnicornMem::ReadGuestBytes(Uc, ConfigVa, &Cfg, sizeof(Cfg));
    uint64_t TimUc = UnicornMem::AllocateVariable(Uc, sizeof(_KTIMER), "WdfTimer");
    uint64_t DpcUc = UnicornMem::AllocateVariable(Uc, sizeof(_KDPC), "WdfTimerDpc");
    if (!TimUc || !DpcUc) { WdfInternal::SafeFreePool(Uc, TimUc); WdfInternal::SafeFreePool(Uc, DpcUc); return kStatusInsufficientResources; }
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Timer, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& R) {
            R.SyncObjUc = TimUc; R.AuxObjUc = DpcUc; R.SyncCallbackUc = Cfg.EvtCallback; R.TimerPeriodMs = Cfg.PeriodMs;
        });
    if (St < 0 || !H) { WdfInternal::SafeFreePool(Uc, TimUc); WdfInternal::SafeFreePool(Uc, DpcUc); return kStatusInsufficientResources; }
    h_KeInitializeTimerEx((_KTIMER*)TimUc, 0);
    h_KeInitializeDpc((PVOID)DpcUc, (PVOID)EnsureTimerDpcSentinel(), (PVOID)H);
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
uint8_t h_WdfTimerStart(uint64_t Globals, uint64_t TimerH, int64_t DueTime) {
    (void)Globals;
    uint64_t TimUc = 0, DpcUc = 0; uint32_t Period = 0;
    WdfInternal::AccessObject(TimerH, [&](WdfInternal::WdfObjectRecord& R) {
        TimUc = R.SyncObjUc; DpcUc = R.AuxObjUc; Period = R.TimerPeriodMs; R.SyncStarted = 1;
    });
    if (!TimUc) return 0;
    LARGE_INTEGER Li{}; Li.QuadPart = DueTime;
    return h_KeSetTimerEx((_KTIMER*)TimUc, Li, (LONG)Period, (_KDPC*)DpcUc) ? 1 : 0;
}
uint8_t h_WdfTimerStop(uint64_t Globals, uint64_t TimerH, uint8_t Wait) {
    (void)Globals; (void)Wait;
    uint64_t TimUc = 0;
    WdfInternal::AccessObject(TimerH, [&](WdfInternal::WdfObjectRecord& R) { TimUc = R.SyncObjUc; R.SyncStarted = 0; });
    return (TimUc && h_KeCancelTimer((_KTIMER*)TimUc)) ? 1 : 0;
}

NTSTATUS h_WdfDpcCreate(uint64_t Globals, uint64_t ConfigVa, uint64_t AttrsVa, uint64_t OutVa) {
    if (!ConfigVa || !OutVa) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    WDF_CALLBACK_CONFIG_X64 Cfg{};
    UnicornMem::ReadGuestBytes(Uc, ConfigVa, &Cfg, 0x10);
    uint64_t DpcUc = UnicornMem::AllocateVariable(Uc, sizeof(_KDPC), "WdfDpc");
    if (!DpcUc) return kStatusInsufficientResources;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Dpc, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& R) { R.SyncObjUc = DpcUc; R.SyncCallbackUc = Cfg.EvtCallback; });
    if (St < 0 || !H) { WdfInternal::SafeFreePool(Uc, DpcUc); return kStatusInsufficientResources; }
    h_KeInitializeDpc((PVOID)DpcUc, (PVOID)EnsureDpcTrampSentinel(), (PVOID)H);
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
uint8_t h_WdfDpcEnqueue(uint64_t Globals, uint64_t DpcH) {
    (void)Globals; uint64_t DpcUc = 0;
    WdfInternal::AccessObjectConst(DpcH, [&](const WdfInternal::WdfObjectRecord& R) { DpcUc = R.SyncObjUc; });
    return (DpcUc && h_KeInsertQueueDpc((_KDPC*)DpcUc, nullptr, nullptr)) ? 1 : 0;
}
uint8_t h_WdfDpcCancel(uint64_t Globals, uint64_t DpcH, uint8_t Wait) {
    (void)Globals; (void)Wait; uint64_t DpcUc = 0;
    WdfInternal::AccessObjectConst(DpcH, [&](const WdfInternal::WdfObjectRecord& R) { DpcUc = R.SyncObjUc; });
    return (DpcUc && h_KeRemoveQueueDpc((_KDPC*)DpcUc)) ? 1 : 0;
}

NTSTATUS h_WdfWorkItemCreate(uint64_t Globals, uint64_t ConfigVa, uint64_t AttrsVa, uint64_t OutVa) {
    if (!ConfigVa || !OutVa) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = WdfInternal::CurrentUc();
    WDF_CALLBACK_CONFIG_X64 Cfg{};
    UnicornMem::ReadGuestBytes(Uc, ConfigVa, &Cfg, 0x10);
    uint64_t IoWi = (uint64_t)h_IoAllocateWorkItem(nullptr);
    if (!IoWi) return kStatusInsufficientResources;
    HANDLE DoneEv = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t H = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::WorkItem, Globals, AttrsVa, 0, &St,
        [&](WdfInternal::WdfObjectRecord& R) {
            R.SyncObjUc = IoWi; R.SyncCallbackUc = Cfg.EvtCallback; R.WorkItemDoneEvent = DoneEv;
        });
    if (St < 0 || !H) {
        if (DoneEv) CloseHandle(DoneEv);
        h_IoFreeWorkItem((PVOID)IoWi);
        return kStatusInsufficientResources;
    }
    return UnicornMem::WriteGuestBytes(Uc, OutVa, &H, sizeof(H)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
void h_WdfWorkItemEnqueue(uint64_t Globals, uint64_t WiH) {
    (void)Globals;
    uint64_t IoWi = 0; HANDLE DoneEv = nullptr;
    WdfInternal::AccessObjectConst(WiH, [&](const WdfInternal::WdfObjectRecord& R) {
        IoWi = R.SyncObjUc; DoneEv = R.WorkItemDoneEvent;
    });
    if (!IoWi) return;
    if (DoneEv) ResetEvent(DoneEv);
    h_IoQueueWorkItem((PVOID)IoWi, (PVOID)EnsureWorkItemTrampSentinel(), 1, (PVOID)WiH);
}
void h_WdfWorkItemFlush(uint64_t Globals, uint64_t WiH) {
    (void)Globals;
    HANDLE DoneEv = nullptr;
    WdfInternal::AccessObjectConst(WiH, [&](const WdfInternal::WdfObjectRecord& R) { DoneEv = R.WorkItemDoneEvent; });
    if (DoneEv) WaitForSingleObject(DoneEv, 2000);
}
uint64_t h_WdfGenericGetParentObject(uint64_t Globals, uint64_t Handle) {
    (void)Globals; uint64_t P = 0;
    WdfInternal::AccessObjectConst(Handle, [&](const WdfInternal::WdfObjectRecord& R) { P = R.ParentHandle; });
    return P;
}

} // namespace

namespace WdfInternal {

void ResetUtilSyncState() {
    gTimerDpcSentinel = 0;
    gDpcTrampSentinel = 0;
    gWorkItemTrampSentinel = 0;
}


void PopulateUtilSlots(uint64_t* S) {
    using namespace WdfFuncEnum;
    S[WdfCollectionCreateTableIndex] = AllocSlotSentinel("wdf!WdfCollectionCreate", (PVOID)&h_WdfCollectionCreate);
    S[WdfCollectionGetCountTableIndex] = AllocSlotSentinel("wdf!WdfCollectionGetCount", (PVOID)&h_WdfCollectionGetCount);
    S[WdfCollectionAddTableIndex] = AllocSlotSentinel("wdf!WdfCollectionAdd", (PVOID)&h_WdfCollectionAdd);
    S[WdfCollectionRemoveTableIndex] = AllocSlotSentinel("wdf!WdfCollectionRemove", (PVOID)&h_WdfCollectionRemove);
    S[WdfCollectionRemoveItemTableIndex] = AllocSlotSentinel("wdf!WdfCollectionRemoveItem", (PVOID)&h_WdfCollectionRemoveItem);
    S[WdfCollectionGetItemTableIndex] = AllocSlotSentinel("wdf!WdfCollectionGetItem", (PVOID)&h_WdfCollectionGetItem);
    S[WdfCollectionGetFirstItemTableIndex] = AllocSlotSentinel("wdf!WdfCollectionGetFirstItem", (PVOID)&h_WdfCollectionGetFirstItem);
    S[WdfCollectionGetLastItemTableIndex] = AllocSlotSentinel("wdf!WdfCollectionGetLastItem", (PVOID)&h_WdfCollectionGetLastItem);

    S[WdfStringCreateTableIndex] = AllocSlotSentinel("wdf!WdfStringCreate", (PVOID)&h_WdfStringCreate);
    S[WdfStringGetUnicodeStringTableIndex] = AllocSlotSentinel("wdf!WdfStringGetUnicodeString", (PVOID)&h_WdfStringGetUnicodeString);

    S[WdfMemoryCreateTableIndex] = AllocSlotSentinel("wdf!WdfMemoryCreate", (PVOID)&h_WdfMemoryCreate);
    S[WdfMemoryCreatePreallocatedTableIndex] = AllocSlotSentinel("wdf!WdfMemoryCreatePreallocated", (PVOID)&h_WdfMemoryCreatePreallocated);
    S[WdfMemoryGetBufferTableIndex] = AllocSlotSentinel("wdf!WdfMemoryGetBuffer", (PVOID)&h_WdfMemoryGetBuffer);
    S[WdfMemoryCopyFromBufferTableIndex] = AllocSlotSentinel("wdf!WdfMemoryCopyFromBuffer", (PVOID)&h_WdfMemoryCopyFromBuffer);
    S[WdfMemoryCopyToBufferTableIndex] = AllocSlotSentinel("wdf!WdfMemoryCopyToBuffer", (PVOID)&h_WdfMemoryCopyToBuffer);

    S[WdfRegistryOpenKeyTableIndex] = AllocSlotSentinel("wdf!WdfRegistryOpenKey", (PVOID)&h_WdfRegistryOpenKey);
    S[WdfRegistryCreateKeyTableIndex] = AllocSlotSentinel("wdf!WdfRegistryCreateKey", (PVOID)&h_WdfRegistryCreateKey);
    S[WdfRegistryCloseTableIndex] = AllocSlotSentinel("wdf!WdfRegistryClose", (PVOID)&h_WdfRegistryClose);
    S[WdfRegistryAssignValueTableIndex] = AllocSlotSentinel("wdf!WdfRegistryAssignValue", (PVOID)&h_WdfRegistryAssignValue);
    S[WdfRegistryQueryValueTableIndex] = AllocSlotSentinel("wdf!WdfRegistryQueryValue", (PVOID)&h_WdfRegistryQueryValue);
    S[WdfRegistryAssignULongTableIndex] = AllocSlotSentinel("wdf!WdfRegistryAssignULong", (PVOID)&h_WdfRegistryAssignULong);
    S[WdfRegistryQueryULongTableIndex] = AllocSlotSentinel("wdf!WdfRegistryQueryULong", (PVOID)&h_WdfRegistryQueryULong);
    S[WdfRegistryAssignUnicodeStringTableIndex] = AllocSlotSentinel("wdf!WdfRegistryAssignUnicodeString", (PVOID)&h_WdfRegistryAssignUnicodeString);
    S[WdfRegistryQueryUnicodeStringTableIndex] = AllocSlotSentinel("wdf!WdfRegistryQueryUnicodeString", (PVOID)&h_WdfRegistryQueryUnicodeString);

    S[WdfSpinLockCreateTableIndex] = AllocSlotSentinel("wdf!WdfSpinLockCreate", (PVOID)&h_WdfSpinLockCreate);
    S[WdfSpinLockAcquireTableIndex] = AllocSlotSentinel("wdf!WdfSpinLockAcquire", (PVOID)&h_WdfSpinLockAcquire);
    S[WdfSpinLockReleaseTableIndex] = AllocSlotSentinel("wdf!WdfSpinLockRelease", (PVOID)&h_WdfSpinLockRelease);
    S[WdfWaitLockCreateTableIndex] = AllocSlotSentinel("wdf!WdfWaitLockCreate", (PVOID)&h_WdfWaitLockCreate);
    S[WdfWaitLockAcquireTableIndex] = AllocSlotSentinel("wdf!WdfWaitLockAcquire", (PVOID)&h_WdfWaitLockAcquire);
    S[WdfWaitLockReleaseTableIndex] = AllocSlotSentinel("wdf!WdfWaitLockRelease", (PVOID)&h_WdfWaitLockRelease);
    S[WdfTimerCreateTableIndex] = AllocSlotSentinel("wdf!WdfTimerCreate", (PVOID)&h_WdfTimerCreate);
    S[WdfTimerStartTableIndex] = AllocSlotSentinel("wdf!WdfTimerStart", (PVOID)&h_WdfTimerStart);
    S[WdfTimerStopTableIndex] = AllocSlotSentinel("wdf!WdfTimerStop", (PVOID)&h_WdfTimerStop);
    S[WdfTimerGetParentObjectTableIndex] = AllocSlotSentinel("wdf!WdfTimerGetParentObject", (PVOID)&h_WdfGenericGetParentObject);
    S[WdfDpcCreateTableIndex] = AllocSlotSentinel("wdf!WdfDpcCreate", (PVOID)&h_WdfDpcCreate);
    S[WdfDpcEnqueueTableIndex] = AllocSlotSentinel("wdf!WdfDpcEnqueue", (PVOID)&h_WdfDpcEnqueue);
    S[WdfDpcCancelTableIndex] = AllocSlotSentinel("wdf!WdfDpcCancel", (PVOID)&h_WdfDpcCancel);
    S[WdfDpcGetParentObjectTableIndex] = AllocSlotSentinel("wdf!WdfDpcGetParentObject", (PVOID)&h_WdfGenericGetParentObject);
    S[WdfWorkItemCreateTableIndex] = AllocSlotSentinel("wdf!WdfWorkItemCreate", (PVOID)&h_WdfWorkItemCreate);
    S[WdfWorkItemEnqueueTableIndex] = AllocSlotSentinel("wdf!WdfWorkItemEnqueue", (PVOID)&h_WdfWorkItemEnqueue);
    S[WdfWorkItemFlushTableIndex] = AllocSlotSentinel("wdf!WdfWorkItemFlush", (PVOID)&h_WdfWorkItemFlush);
    S[WdfWorkItemGetParentObjectTableIndex] = AllocSlotSentinel("wdf!WdfWorkItemGetParentObject", (PVOID)&h_WdfGenericGetParentObject);
}

} // namespace WdfInternal
