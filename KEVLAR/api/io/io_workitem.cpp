#include "include/common.h"
#include "io_device.h"
#include "core/registry/virtual_fs.h"
#include "core/exec/timing_spoof.h"
#include "core/process/unicorn_threading.h"
#include "core/io/io_manager.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_event.h"
#include "api/ps/ps_process.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <atomic>
#include <cwctype>
#include <thread>


static wchar_t UpcaseWideChar(wchar_t Ch, BOOLEAN IgnoreCase, const wchar_t* HostUpcaseTable) {
    if (!IgnoreCase) return Ch;
    if (HostUpcaseTable) return HostUpcaseTable[(uint16_t)Ch];
    return (wchar_t)towupper(Ch);
}

static bool MatchExpressionRec(const wchar_t* Expr, size_t ExprLen, size_t Ei,
    const wchar_t* Name, size_t NameLen, size_t Ni,
    BOOLEAN IgnoreCase, const wchar_t* HostUpcase) {
    while (Ei < ExprLen) {
        wchar_t Ec = UpcaseWideChar(Expr[Ei], IgnoreCase, HostUpcase);
        if (Ec == L'*') {
            while (Ei < ExprLen && Expr[Ei] == L'*') ++Ei;
            if (Ei == ExprLen) return true;
            for (size_t K = Ni; K <= NameLen; ++K) {
                if (MatchExpressionRec(Expr, ExprLen, Ei, Name, NameLen, K, IgnoreCase, HostUpcase))
                    return true;
            }
            return false;
        }
        if (Ec == L'<') { // DOS_STAR: matches 0 or more chars up to last '.' in Name
            size_t LastDot = NameLen;
            for (size_t P = Ni; P < NameLen; ++P) {
                if (Name[P] == L'.') LastDot = P;
            }
            size_t Limit = (LastDot < NameLen) ? LastDot : NameLen;
            for (size_t K = Ni; K <= Limit; ++K) {
                if (MatchExpressionRec(Expr, ExprLen, Ei + 1, Name, NameLen, K, IgnoreCase, HostUpcase))
                    return true;
            }
            return false;
        }
        if (Ec == L'>') { // DOS_QM: matches any single non-dot char, or 0 chars before '.' or end
            if (Ni < NameLen && Name[Ni] != L'.') {
                if (MatchExpressionRec(Expr, ExprLen, Ei + 1, Name, NameLen, Ni + 1, IgnoreCase, HostUpcase))
                    return true;
            }
            if (Ni == NameLen || Name[Ni] == L'.') {
                return MatchExpressionRec(Expr, ExprLen, Ei + 1, Name, NameLen, Ni, IgnoreCase, HostUpcase);
            }
            return false;
        }
        if (Ec == L'"') { // DOS_DOT: matches '.' or end-of-name
            if (Ni < NameLen && Name[Ni] == L'.') {
                ++Ei; ++Ni;
                continue;
            }
            if (Ni == NameLen) {
                ++Ei;
                continue;
            }
            return false;
        }
        if (Ni >= NameLen)
            return false;
        if (Ec == L'?') {
            ++Ei; ++Ni;
            continue;
        }
        wchar_t Nc = UpcaseWideChar(Name[Ni], IgnoreCase, HostUpcase);
        if (Ec != Nc)
            return false;
        ++Ei; ++Ni;
    }
    return Ni == NameLen;
}

BOOLEAN h_FsRtlIsNameInExpression(PUNICODE_STRING Expression, PUNICODE_STRING Name, BOOLEAN IgnoreCase, PWCH UpcaseTable) {
    if (!Expression || !Name) return FALSE;
    auto* HostExpr = UcPtr(Expression);
    auto* HostName = UcPtr(Name);
    if (!HostExpr || !HostName) return FALSE;
    if (HostExpr->Length == 0 || HostName->Length == 0)
        return (HostExpr->Length == 0 && HostName->Length == 0) ? TRUE : FALSE;

    const wchar_t* ExprBuf = HostExpr->Buffer ? UcPtr(HostExpr->Buffer) : nullptr;
    const wchar_t* NameBuf = HostName->Buffer ? UcPtr(HostName->Buffer) : nullptr;
    if (!ExprBuf || !NameBuf) return FALSE;
    const wchar_t* HostUpcase = UpcaseTable ? UcPtr(UpcaseTable) : nullptr;

    size_t ExprChars = HostExpr->Length / sizeof(wchar_t);
    size_t NameChars = HostName->Length / sizeof(wchar_t);
    return MatchExpressionRec(ExprBuf, ExprChars, 0, NameBuf, NameChars, 0, IgnoreCase, HostUpcase) ? TRUE : FALSE;
}

void h_FsRtlPostStackOverflow(PVOID Context, PVOID Event, PVOID StackOverflowRoutine) {
    Logger::Log("{YEL}\tFsRtlPostStackOverflow: ctx=%p ev=%p routine=%p{RESET}\n", Context, Event, StackOverflowRoutine);
    if (StackOverflowRoutine) {
        UnicornThread::CreateEx((uint64_t)StackOverflowRoutine, (uint64_t)Context, (uint64_t)Event, 0, 0, nullptr);
    }
}

void* h_IoThreadToProcess(void* Thread) {
    Logger::Log("{CYN}\tIoThreadToProcess: thread=%p{RESET}\n", Thread);
    auto HostThread = (_ETHREAD*)UcPtr((_ETHREAD*)Thread);
    if (HostThread) {
        return (void*)HostThread->Tcb.Process;
    }
    return nullptr;
}

struct KEVLAR_IO_WORK_ITEM {
    uint64_t DeviceObject;
    uint64_t WorkerRoutine;
    uint32_t QueueType;
    uint64_t Context;
    uint64_t IoObject;
};

struct KEVLAR_EX_WORK_QUEUE_ITEM {
    LIST_ENTRY List;
    uint64_t WorkerRoutine;
    uint64_t Parameter;
};

namespace {
std::atomic<uint32_t> gActiveWorkItems{0};
std::mutex gWorkItemThreadsLock;
std::vector<std::thread> gWorkItemThreads;

void ReapFinishedWorkItemThreadsLocked() {
    // Detached/joined lifecycle: join all on DrainKernelWorkItems; keep vector bounded
    if (gWorkItemThreads.size() > 64 && gActiveWorkItems.load(std::memory_order_acquire) == 0) {
        std::vector<std::thread> Done;
        Done.swap(gWorkItemThreads);
        for (auto& T : Done) {
            if (T.joinable()) T.join();
        }
    }
}

void SpawnAsyncGuestWorkItem(uint64_t RoutineUc, uint64_t Arg1, uint64_t Arg2, uint64_t Arg3, uint32_t NumArgs) {
    if (!RoutineUc || KevlarGlobal::StopRequested)
        return;
    gActiveWorkItems.fetch_add(1, std::memory_order_acq_rel);
    std::lock_guard<std::mutex> Guard(gWorkItemThreadsLock);
    ReapFinishedWorkItemThreadsLocked();
    gWorkItemThreads.emplace_back([RoutineUc, Arg1, Arg2, Arg3, NumArgs]() {
        if (!KevlarGlobal::StopRequested) {
            UnicornEmu::InvokeGuestFunction(
                RoutineUc, Arg1, Arg2, Arg3, 0, NumArgs, nullptr, 0 /*PASSIVE_LEVEL*/);
        }
        gActiveWorkItems.fetch_sub(1, std::memory_order_acq_rel);
    });
}
} // namespace

bool HasActiveKernelWorkItems() {
    return gActiveWorkItems.load(std::memory_order_acquire) > 0;
}

void DrainKernelWorkItems(DWORD MaxWaitMs) {
    DWORD Waited = 0;
    while (gActiveWorkItems.load(std::memory_order_acquire) > 0 && Waited < MaxWaitMs) {
        Sleep(10);
        Waited += 10;
    }
    std::vector<std::thread> ToJoin;
    if (gActiveWorkItems.load(std::memory_order_acquire) == 0 || KevlarGlobal::StopRequested) {
        std::lock_guard<std::mutex> Guard(gWorkItemThreadsLock);
        if (gActiveWorkItems.load(std::memory_order_acquire) == 0 || KevlarGlobal::StopRequested) {
            ToJoin.swap(gWorkItemThreads);
        }
    }
    for (auto& T : ToJoin) {
        if (T.joinable()) T.join();
    }
}

PVOID h_IoAllocateWorkItem(_DEVICE_OBJECT* DeviceObject) {
    uint64_t UcAddr = UnicornMem::AllocatePoolWithTag(UnicornThread::GetCurrentEngine(), sizeof(KEVLAR_IO_WORK_ITEM), 'IoWI');
    if (!UcAddr) {
        Logger::Log("{RED}IoAllocateWorkItem: allocation failed{RESET}\n");
        return NULL;
    }

    auto HostItem = (KEVLAR_IO_WORK_ITEM*)UnicornMem::UcToHost(UcAddr);
    if (HostItem) {
        memset(HostItem, 0, sizeof(KEVLAR_IO_WORK_ITEM));
        HostItem->DeviceObject = (uint64_t)DeviceObject;
        HostItem->IoObject = (uint64_t)DeviceObject;
    }

    Logger::Log("{GRN}IoAllocateWorkItem: DevObj=%p -> WorkItem=0x%llx{RESET}\n", DeviceObject, UcAddr);
    return (PVOID)UcAddr;
}

void h_IoFreeWorkItem(PVOID IoWorkItem) {
    Logger::Log("{GRN}IoFreeWorkItem: 0x%llx{RESET}\n", (uint64_t)IoWorkItem);
    if (IoWorkItem && UnicornMem::IsTracked((uint64_t)IoWorkItem)) {
        UnicornMem::FreePool(UnicornThread::GetCurrentEngine(), (uint64_t)IoWorkItem);
    }
}

void h_IoQueueWorkItem(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context) {
    Logger::Log("{CYN}IoQueueWorkItem: WorkItem=%p Routine=%p Queue=%u Ctx=%p{RESET}\n",
        IoWorkItem, WorkerRoutine, QueueType, Context);
    if (!WorkerRoutine)
        return;

    auto HostItem = IoWorkItem ? (KEVLAR_IO_WORK_ITEM*)UcPtr((KEVLAR_IO_WORK_ITEM*)IoWorkItem) : nullptr;
    if (HostItem) {
        HostItem->WorkerRoutine = (uint64_t)WorkerRoutine;
        HostItem->QueueType = QueueType;
        HostItem->Context = (uint64_t)Context;
    }

    uint64_t TargetObj = HostItem ? (HostItem->DeviceObject ? HostItem->DeviceObject : HostItem->IoObject) : 0;
    SpawnAsyncGuestWorkItem((uint64_t)WorkerRoutine, TargetObj, (uint64_t)Context, 0, 2);
}

void h_IoQueueWorkItemEx(PVOID IoWorkItem, PVOID WorkerRoutine, uint32_t QueueType, PVOID Context) {
    Logger::Log("{CYN}IoQueueWorkItemEx: WorkItem=%p Routine=%p Queue=%u Ctx=%p{RESET}\n",
        IoWorkItem, WorkerRoutine, QueueType, Context);
    if (!WorkerRoutine)
        return;

    auto HostItem = IoWorkItem ? (KEVLAR_IO_WORK_ITEM*)UcPtr((KEVLAR_IO_WORK_ITEM*)IoWorkItem) : nullptr;
    if (HostItem) {
        HostItem->WorkerRoutine = (uint64_t)WorkerRoutine;
        HostItem->QueueType = QueueType;
        HostItem->Context = (uint64_t)Context;
    }

    uint64_t TargetObj = HostItem ? (HostItem->IoObject ? HostItem->IoObject : HostItem->DeviceObject) : 0;
    SpawnAsyncGuestWorkItem((uint64_t)WorkerRoutine, TargetObj, (uint64_t)Context, (uint64_t)IoWorkItem, 3);
}

void h_IoInitializeWorkItem(PVOID IoObject, PVOID IoWorkItem) {
    Logger::Log("{CYN}IoInitializeWorkItem: IoObj=%p WorkItem=%p{RESET}\n", IoObject, IoWorkItem);

    auto HostItem = IoWorkItem ? (KEVLAR_IO_WORK_ITEM*)UcPtr((KEVLAR_IO_WORK_ITEM*)IoWorkItem) : nullptr;
    if (HostItem) {
        memset(HostItem, 0, sizeof(KEVLAR_IO_WORK_ITEM));
        HostItem->IoObject = (uint64_t)IoObject;
        HostItem->DeviceObject = (uint64_t)IoObject;
    }
}

void h_IoUninitializeWorkItem(PVOID IoWorkItem) {
    Logger::Log("{GRY}IoUninitializeWorkItem: WorkItem=%p{RESET}\n", IoWorkItem);
    if (IoWorkItem) {
        if (auto* HostItem = (KEVLAR_IO_WORK_ITEM*)UcPtr((KEVLAR_IO_WORK_ITEM*)IoWorkItem)) {
            HostItem->WorkerRoutine = 0;
            HostItem->Context = 0;
        }
    }
}

ULONG h_IoSizeofWorkItem() {
    return (ULONG)sizeof(KEVLAR_IO_WORK_ITEM);
}

void h_ExQueueWorkItem(PVOID WorkItem, uint32_t QueueType) {
    (void)QueueType;
    if (!WorkItem)
        return;
    auto* HostItem = (KEVLAR_EX_WORK_QUEUE_ITEM*)UcPtr((KEVLAR_EX_WORK_QUEUE_ITEM*)WorkItem);
    if (!HostItem || !HostItem->WorkerRoutine)
        return;
    Logger::Log("{CYN}ExQueueWorkItem: Item=%p Routine=0x%llx Param=0x%llx Queue=%u{RESET}\n",
        WorkItem, HostItem->WorkerRoutine, HostItem->Parameter, QueueType);
    SpawnAsyncGuestWorkItem(HostItem->WorkerRoutine, HostItem->Parameter, 0, 0, 1);
}

static std::mutex gWmiBlockMu;
static std::unordered_map<uint64_t, GUID> gWmiBlocks;

bool IoWmiCloseBlockIfTracked(uint64_t ObjUc) {
    if (!ObjUc) return false;
    {
        std::lock_guard<std::mutex> Guard(gWmiBlockMu);
        auto It = gWmiBlocks.find(ObjUc);
        if (It == gWmiBlocks.end()) return false;
        gWmiBlocks.erase(It);
    }
    if (auto* ObjHost = (uint8_t*)UnicornMem::UcToHost(ObjUc)) {
        memset(ObjHost, 0, 0x40);
    }
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (UnicornMem::IsTracked(ObjUc)) {
        UnicornMem::FreePool(Uc, ObjUc);
    }
    return true;
}

bool IoWmiLookupBlockGuid(uint64_t ObjUc, GUID& OutGuid) {
    OutGuid = {};
    if (!ObjUc) return false;
    {
        std::lock_guard<std::mutex> Guard(gWmiBlockMu);
        auto It = gWmiBlocks.find(ObjUc);
        if (It != gWmiBlocks.end()) {
            OutGuid = It->second;
            return true;
        }
    }
    const auto* ObjHost = (const uint8_t*)UnicornMem::UcToHost(ObjUc);
    if (!ObjHost || ReadLe<uint32_t>(ObjHost + 0x00) != 0x574D424Fu)
        return false;
    memcpy(&OutGuid, ObjHost + 0x08, sizeof(GUID));
    return true;
}

NTSTATUS h_IoWMIOpenBlock(LPCGUID Guid, ULONG DesiredAccess, PVOID* DataBlockObject) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe((GUID*)Guid, LocalGuid);
    auto HostDbo = DataBlockObject ? UcPtr(DataBlockObject) : nullptr;
    if (!HostGuid || !HostDbo) return STATUS_INVALID_PARAMETER;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t ObjUc = UnicornMem::AllocateVariable(Uc, 0x40, "WmiDataBlockObject");
    auto* ObjHost = ObjUc ? (uint8_t*)UnicornMem::UcToHost(ObjUc) : nullptr;
    if (!ObjUc || !ObjHost) {
        *HostDbo = nullptr;
        return (NTSTATUS)0xC000009AL;
    }
    memset(ObjHost, 0, 0x40);
    WriteLe<uint32_t>(ObjHost + 0x00, static_cast<uint32_t>(0x574D424Fu)); // 'OBMW'
    WriteLe<uint32_t>(ObjHost + 0x04, static_cast<uint32_t>(DesiredAccess));
    memcpy(ObjHost + 0x08, HostGuid, sizeof(GUID));
    {
        std::lock_guard<std::mutex> Guard(gWmiBlockMu);
        gWmiBlocks[ObjUc] = *HostGuid;
    }
    *HostDbo = (PVOID)ObjUc;
    Logger::Log("{CYN}\tIoWMIOpenBlock: %08x-%04x-%04x access=0x%x -> obj=0x%llx{RESET}\n",
        HostGuid->Data1, HostGuid->Data2, HostGuid->Data3, DesiredAccess, ObjUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_IoWMIQueryAllData(PVOID DataBlockObject, PULONG InOutBufferSize, PVOID OutBuffer) {
    auto* HostSize = InOutBufferSize ? UcPtr(InOutBufferSize) : nullptr;
    if (!DataBlockObject || !HostSize) return STATUS_INVALID_PARAMETER;

    GUID BlockGuid = {};
    bool ValidBlock = false;
    {
        std::lock_guard<std::mutex> Guard(gWmiBlockMu);
        auto It = gWmiBlocks.find((uint64_t)DataBlockObject);
        if (It != gWmiBlocks.end()) {
            BlockGuid = It->second;
            ValidBlock = true;
        }
    }
    if (!ValidBlock) {
        const auto* ObjHost = (const uint8_t*)UnicornMem::UcToHost((uint64_t)DataBlockObject);
        if (!ObjHost || ReadLe<uint32_t>(ObjHost + 0x00) != 0x574D424Fu)
            return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        memcpy(&BlockGuid, ObjHost + 0x08, sizeof(GUID));
    }

    const bool IsRawSmbios = (BlockGuid.Data1 == 0x8F680850u && BlockGuid.Data2 == 0xA584u && BlockGuid.Data3 == 0x11D1u);
    std::vector<uint8_t> Payload;
    if (IsRawSmbios) {
        const auto Prof = KevlarTelemetry::GetProfileSnapshot();
        auto AppendStrs = [](std::vector<uint8_t>& Dst, std::initializer_list<const std::string*> List) {
            for (const std::string* S : List) {
                Dst.insert(Dst.end(), S->begin(), S->end());
                Dst.push_back(0);
            }
            Dst.push_back(0);
        };
        const std::string BiosVendor = !Prof.BiosVendor.empty() ? Prof.BiosVendor : "Generic UEFI BIOS";
        const std::string BiosVer = !Prof.BiosVersion.empty() ? Prof.BiosVersion : "1.00";
        const std::string BiosDate = !Prof.BiosDate.empty() ? Prof.BiosDate : "01/01/2025";
        const std::string SysManuf = !Prof.SmbiosManufacturer.empty() ? Prof.SmbiosManufacturer : "Generic Manufacturer";
        const std::string SysProd = !Prof.SmbiosProduct.empty() ? Prof.SmbiosProduct : "Generic System";
        const std::string SysVer = !Prof.SmbiosVersion.empty() ? Prof.SmbiosVersion : "1.0";
        const std::string SysSerial = !Prof.SmbiosSerial.empty() ? Prof.SmbiosSerial : "000000000000";
        std::vector<uint8_t> Tables;
        const uint8_t Type0Hdr[24] = { 0, 0x18, 0x00, 0x00, 1, 2, 0x00, 0xE0, 3, 0x1F, 0x80, 0x98, 0x09, 0x00, 0, 0, 0, 0, 0x03, 0x01, 5, 19, 0xFF, 0xFF };
        Tables.insert(Tables.end(), Type0Hdr, Type0Hdr + sizeof(Type0Hdr));
        AppendStrs(Tables, { &BiosVendor, &BiosVer, &BiosDate });
        const uint8_t Type1Hdr[27] = { 1, 0x1B, 0x01, 0x00, 1, 2, 3, 4, 0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88, 6, 0, 0 };
        Tables.insert(Tables.end(), Type1Hdr, Type1Hdr + sizeof(Type1Hdr));
        AppendStrs(Tables, { &SysManuf, &SysProd, &SysVer, &SysSerial });
        const uint8_t Type127[6] = { 127, 4, 0xFE, 0x00, 0, 0 };
        Tables.insert(Tables.end(), Type127, Type127 + sizeof(Type127));
        Payload.resize(8 + Tables.size(), 0);
        Payload[1] = 3;
        Payload[2] = 5;
        WriteLe<uint32_t>(Payload.data() + 4, static_cast<uint32_t>((uint32_t)Tables.size()));
        memcpy(Payload.data() + 8, Tables.data(), Tables.size());
    } else {
        Payload.assign(32, 0);
        WriteLe<uint32_t>(Payload.data() + 0, static_cast<uint32_t>(1u));
    }

    const size_t AlignedPayload = (Payload.size() + 7u) & ~7u;
    static const wchar_t kInstName[] = L"ACPI\\PNP0C14\\0";
    const USHORT InstNameBytes = (USHORT)(wcslen(kInstName) * sizeof(wchar_t));
    const ULONG NameArrOff = (ULONG)(0x40u + AlignedPayload);
    const ULONG NameDataOff = NameArrOff + 4u;
    const ULONG TotalSize = (ULONG)((NameDataOff + 2u + InstNameBytes + 2u + 7u) & ~7u);

    const ULONG CallerAvail = *HostSize;
    auto* HostOut = OutBuffer ? (uint8_t*)UcPtr(OutBuffer) : nullptr;
    *HostSize = TotalSize;
    if (CallerAvail < TotalSize || !HostOut) {
        if (HostOut && CallerAvail >= 0x34u) {
            memset(HostOut, 0, 0x34u);
            WriteLe<uint32_t>(HostOut + 0x00, static_cast<uint32_t>(0x34u));
            WriteLe<int64_t>(HostOut + 0x10, static_cast<int64_t>(GetVirtualSystemTime100Ns()));
            memcpy(HostOut + 0x18, &BlockGuid, sizeof(GUID));
            WriteLe<uint32_t>(HostOut + 0x2C, static_cast<uint32_t>(0x00000020u)); // WNODE_FLAG_TOO_SMALL
            WriteLe<uint32_t>(HostOut + 0x30, static_cast<uint32_t>(TotalSize));
        }
        return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    }

    memset(HostOut, 0, TotalSize);
    WriteLe<uint32_t>(HostOut + 0x00, static_cast<uint32_t>(TotalSize));
    WriteLe<uint32_t>(HostOut + 0x04, static_cast<uint32_t>(1u));
    WriteLe<int64_t>(HostOut + 0x10, static_cast<int64_t>(GetVirtualSystemTime100Ns()));
    memcpy(HostOut + 0x18, &BlockGuid, sizeof(GUID));
    WriteLe<uint32_t>(HostOut + 0x2C, static_cast<uint32_t>(0x00000021u)); // WNODE_FLAG_ALL_DATA | WNODE_FLAG_FIXED_INSTANCE_SIZE
    WriteLe<uint32_t>(HostOut + 0x30, static_cast<uint32_t>(0x40u));       // DataBlockOffset
    WriteLe<uint32_t>(HostOut + 0x34, static_cast<uint32_t>(1u));          // InstanceCount
    WriteLe<uint32_t>(HostOut + 0x38, static_cast<uint32_t>(NameArrOff));  // OffsetInstanceNameOffsets
    WriteLe<uint32_t>(HostOut + 0x3C, static_cast<uint32_t>((uint32_t)Payload.size()));
    memcpy(HostOut + 0x40, Payload.data(), Payload.size());
    WriteLe<uint32_t>(HostOut + NameArrOff, static_cast<uint32_t>(NameDataOff));
    WriteLe<uint16_t>(HostOut + NameDataOff, static_cast<uint16_t>(InstNameBytes));
    memcpy(HostOut + NameDataOff + 2u, kInstName, InstNameBytes);
    return STATUS_SUCCESS;
}

NTSTATUS h_IoGetDeviceProperty(_DEVICE_OBJECT* DeviceObject, uint32_t DeviceProperty, ULONG BufferLength, PVOID PropertyBuffer, PULONG ResultLength) {
    (void)DeviceObject;
    auto* HostResLen = ResultLength ? UcPtr(ResultLength) : nullptr;
    auto* HostBuf = PropertyBuffer ? UcPtr(PropertyBuffer) : nullptr;
    const wchar_t* StrProp = nullptr;
    bool IsMultiSz = false, IsDword = false;
    uint32_t DwordProp = 0;

    switch (DeviceProperty) {
    case 0: StrProp = L"PCI Express Root Complex"; break;
    case 1:
    case 2: StrProp = L"PCI\\VEN_8086&DEV_A700\0"; IsMultiSz = true; break;
    case 7: StrProp = L"System"; break;
    case 11: StrProp = L"(Standard system devices)"; break;
    case 14: StrProp = L"\\Device\\NTPNP_PCI0000"; break;
    case 16:
        if (HostResLen) *HostResLen = sizeof(GUID);
        if (BufferLength < sizeof(GUID) || !HostBuf) return (NTSTATUS)0xC0000023;
        memset(HostBuf, 0, sizeof(GUID));
        return STATUS_SUCCESS;
    case 17: DwordProp = 5; IsDword = true; break;
    case 18:
    case 20: DwordProp = 0; IsDword = true; break;
    case 19: StrProp = L"PCI"; break;
    default:
        if (HostResLen) *HostResLen = 0;
        return (NTSTATUS)0xC0000034;
    }

    if (IsDword) {
        if (HostResLen) *HostResLen = sizeof(uint32_t);
        if (BufferLength < sizeof(uint32_t) || !HostBuf) return (NTSTATUS)0xC0000023;
        *(uint32_t*)HostBuf = DwordProp;
        return STATUS_SUCCESS;
    }

    ULONG ReqBytes = (ULONG)((wcslen(StrProp) + (IsMultiSz ? 2 : 1)) * sizeof(wchar_t));
    if (HostResLen) *HostResLen = ReqBytes;
    if (BufferLength < ReqBytes || !HostBuf) return (NTSTATUS)0xC0000023;
    memset(HostBuf, 0, ReqBytes);
    memcpy(HostBuf, StrProp, wcslen(StrProp) * sizeof(wchar_t));
    return STATUS_SUCCESS;
}

PVOID h_IoAllocateIrp(CCHAR StackSize, BOOLEAN ChargeQuota) {
    (void)ChargeQuota;
    uint8_t Slots = (StackSize > 0) ? (uint8_t)StackSize : 1;
    uint32_t PacketSize = (uint32_t)(sizeof(_IRP) + (size_t)Slots * sizeof(_IO_STACK_LOCATION));
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t IrpUc = UnicornMem::AllocatePoolWithTag(Uc, PacketSize, ' prI');
    if (!IrpUc) return nullptr;
    h_IoInitializeIrp((PVOID)IrpUc, (USHORT)PacketSize, (CCHAR)Slots);
    return (PVOID)IrpUc;
}

void h_IoInitializeIrp(PVOID Irp, USHORT PacketSize, CCHAR StackSize) {
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp);
    if (!HostIrp || PacketSize < sizeof(_IRP)) return;
    memset(HostIrp, 0, PacketSize);
    uint8_t Slots = (StackSize > 0) ? (uint8_t)StackSize : 1;
    HostIrp->Type = 6;
    HostIrp->Size = PacketSize;
    HostIrp->StackCount = (CHAR)Slots;
    HostIrp->CurrentLocation = (CHAR)(Slots + 1);
    uint64_t FirstSlotUc = (uint64_t)Irp + sizeof(_IRP);
    HostIrp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(FirstSlotUc + (uint64_t)Slots * sizeof(_IO_STACK_LOCATION));
}

void h_IoFreeIrp(PVOID Irp) {
    if (!Irp) return;
    uint64_t IrpUc = (uint64_t)Irp;
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost(IrpUc);
    IoPurgeCompletionOverridesForIrp(IrpUc, (HostIrp && HostIrp->Size > 0) ? HostIrp->Size : 0x400u);
    IoUntrackSecondaryIrpOnFree(IrpUc);
    if (UnicornMem::IsTracked(IrpUc)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, IrpUc);
    }
}

NTSTATUS h_IofCallDriver(_DEVICE_OBJECT* DeviceObject, PVOID Irp) {
    if (!DeviceObject || !Irp) return STATUS_INVALID_PARAMETER;
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp);
    auto* HostDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost((uint64_t)DeviceObject);
    if (!HostIrp || HostIrp->CurrentLocation <= 1) return STATUS_INVALID_PARAMETER;

    HostIrp->CurrentLocation--;
    HostIrp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(
        (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION));

    uint64_t CurSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation;
    auto* Sp = CurSlotUc ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost(CurSlotUc) : nullptr;
    UCHAR MajorIdx = 0;
    if (Sp) {
        Sp->DeviceObject = DeviceObject;
        MajorIdx = Sp->MajorFunction;
    }
    if (MajorIdx >= 28) {
        HostIrp->IoStatus.Status = (NTSTATUS)0xC0000010L; // STATUS_INVALID_DEVICE_REQUEST
        HostIrp->IoStatus.Information = 0;
        h_IofCompleteRequest(Irp, 0);
        return (NTSTATUS)0xC0000010L;
    }

    auto* HostDrv = (HostDev && HostDev->DriverObject)
        ? (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)HostDev->DriverObject)
        : nullptr;
    uint64_t DispatchFn = HostDrv ? (uint64_t)HostDrv->MajorFunction[MajorIdx] : 0;

    if (DispatchFn != 0) {
        {
            std::shared_lock<std::shared_mutex> SGuard(UnicornEmu::EngineLock);
            auto SIt = UnicornEmu::SentinelMap.find(DispatchFn);
            if (SIt != UnicornEmu::SentinelMap.end() && SIt->second.HostFunc) {
                auto HostDispatch = reinterpret_cast<NTSTATUS(NTAPI*)(_DEVICE_OBJECT*, _IRP*)>(SIt->second.HostFunc);
                SGuard.unlock();
                return HostDispatch(DeviceObject, (_IRP*)Irp);
            }
        }
        uint64_t RetRax = 0;
        uint8_t CurIrql = UnicornEmu::GetEngineIrql(UnicornThread::GetCurrentEngine());
        if (UnicornEmu::InvokeGuestFunction(
                DispatchFn, (uint64_t)DeviceObject, (uint64_t)Irp, 0, 0, 2, &RetRax, CurIrql)) {
            return (NTSTATUS)(uint32_t)RetRax;
        }
    }

    HostIrp->IoStatus.Status = (NTSTATUS)0xC0000010L; // STATUS_INVALID_DEVICE_REQUEST
    HostIrp->IoStatus.Information = 0;
    h_IofCompleteRequest(Irp, 0);
    return (NTSTATUS)0xC0000010L;
}

namespace {
    std::atomic<bool> gCancelSpinLockHeld{ false };
    std::atomic<DWORD> gCancelSpinLockOwnerTid{ 0 };
    uint32_t gCancelSpinLockDepth = 0;
    std::mutex gSafeCompletionMu;
    std::unordered_map<uint64_t, uint64_t> gSafeCompletionDevMap; // SlotUc -> DeviceObjectUc

    uint8_t AcquireCancelSpinLockInternal() {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        const uint8_t OldIrql = UnicornEmu::GetEngineIrql(Uc);
        const DWORD CurTid = GetCurrentThreadId();
        if (gCancelSpinLockHeld.load(std::memory_order_acquire) &&
            gCancelSpinLockOwnerTid.load(std::memory_order_acquire) == CurTid) {
            gCancelSpinLockDepth++;
        } else {
            int Spins = 0;
            while (gCancelSpinLockHeld.exchange(true, std::memory_order_acquire)) {
                if (++Spins > 64) {
                    SwitchToThread();
                }
            }
            gCancelSpinLockOwnerTid.store(CurTid, std::memory_order_release);
            gCancelSpinLockDepth = 1u;
        }
        if (OldIrql < 2u) {
            UnicornEmu::SetEngineIrql(Uc, 2u /* DISPATCH_LEVEL */);
        }
        return OldIrql;
    }

    void ReleaseCancelSpinLockInternal(uint8_t RestoreIrql) {
        const DWORD CurTid = GetCurrentThreadId();
        if (gCancelSpinLockHeld.load(std::memory_order_acquire) &&
            gCancelSpinLockOwnerTid.load(std::memory_order_acquire) == CurTid) {
            if (gCancelSpinLockDepth > 1u) {
                gCancelSpinLockDepth--;
            } else {
                gCancelSpinLockDepth = 0u;
                gCancelSpinLockOwnerTid.store(0u, std::memory_order_release);
                gCancelSpinLockHeld.store(false, std::memory_order_release);
            }
        }
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        const uint8_t TargetIrql = (uint8_t)(RestoreIrql & 0xFu);
        UnicornEmu::SetEngineIrql(Uc, TargetIrql);
        if (TargetIrql == 0u) {
            KeDeliverPendingApcsForCurrentThread();
        }
    }
}

void h_IoAcquireCancelSpinLock(uint8_t* Irql) {
    const uint8_t OldIrql = AcquireCancelSpinLockInternal();
    if (Irql) {
        if (auto* HostIrql = UcPtr(Irql)) {
            *HostIrql = OldIrql;
        }
    }
}

void h_IoReleaseCancelSpinLock(uint8_t Irql) {
    ReleaseCancelSpinLockInternal(Irql);
}

BOOLEAN h_IoCancelIrp(PVOID Irp) {
    if (!Irp)
        return FALSE;
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp);
    if (!HostIrp)
        return FALSE;

    auto* CallerUc = UnicornThread::GetCurrentEngine();
    if (!CallerUc) CallerUc = UnicornEmu::PrimaryEngine;
    const uint8_t OldIrql = AcquireCancelSpinLockInternal();

    if (HostIrp->Type != 6 /*IO_TYPE_IRP*/) {
        ReleaseCancelSpinLockInternal(OldIrql);
        return FALSE;
    }
    HostIrp->Cancel = 1;
    const uint64_t CancelFn = (uint64_t)_InterlockedExchange64(
        reinterpret_cast<volatile LONG64*>(&HostIrp->CancelRoutine), 0LL);
    const int64_t SignedCancelFn = (int64_t)CancelFn;
    const int64_t TopBits = SignedCancelFn >> 47;
    if (CancelFn == 0 || CancelFn == 0xDDDDDDDDDDDDDDDDULL || (TopBits != 0 && TopBits != -1)) {
        ReleaseCancelSpinLockInternal(OldIrql);
        return FALSE;
    }

    HostIrp->CancelIrql = OldIrql;
    uint64_t CurSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation;
    auto* Sp = CurSlotUc ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost(CurSlotUc) : nullptr;
    uint64_t DevUc = (Sp && Sp->DeviceObject) ? (uint64_t)Sp->DeviceObject : 0ULL;

    Logger::Log("{YEL}\tIoCancelIrp: IRP=0x%llx CancelRoutine=0x%llx Dev=0x%llx CancelIrql=%u{RESET}\n",
        (uint64_t)Irp, CancelFn, DevUc, (unsigned)OldIrql);

    bool Invoked = false;
    {
        std::shared_lock<std::shared_mutex> SGuard(UnicornEmu::EngineLock);
        auto SIt = UnicornEmu::SentinelMap.find(CancelFn);
        if (SIt != UnicornEmu::SentinelMap.end() && SIt->second.HostFunc) {
            auto HostCancel = reinterpret_cast<void(NTAPI*)(_DEVICE_OBJECT*, _IRP*)>(SIt->second.HostFunc);
            SGuard.unlock();
            HostCancel((_DEVICE_OBJECT*)DevUc, (_IRP*)Irp);
            Invoked = true;
        }
    }
    if (!Invoked) {
        UnicornEmu::InvokeGuestFunction(CancelFn, DevUc, (uint64_t)Irp, 0, 0, 2, nullptr, 2u /* DISPATCH_LEVEL */);
    }

    // CancelRoutine is architecturally required to call IoReleaseCancelSpinLock(Irp->CancelIrql);
    // defensively release ONLY if this thread still owns the cancel spinlock, never clobbering another thread.
    if (gCancelSpinLockHeld.load(std::memory_order_acquire) &&
        gCancelSpinLockOwnerTid.load(std::memory_order_acquire) == GetCurrentThreadId()) {
        gCancelSpinLockDepth = 0u;
        gCancelSpinLockOwnerTid.store(0u, std::memory_order_release);
        gCancelSpinLockHeld.store(false, std::memory_order_release);
    }
    UnicornEmu::SetEngineIrql(CallerUc, (uint8_t)(OldIrql & 0xFu));
    if ((OldIrql & 0xFu) == 0u) {
        KeDeliverPendingApcsForCurrentThread();
    }
    return TRUE;
}

NTSTATUS h_IoSetCompletionRoutineEx(
    _DEVICE_OBJECT* DeviceObject,
    PVOID Irp,
    PVOID CompletionRoutine,
    PVOID Context,
    BOOLEAN InvokeOnSuccess,
    BOOLEAN InvokeOnError,
    BOOLEAN InvokeOnCancel)
{
    if (!DeviceObject || !Irp || !CompletionRoutine ||
        (!InvokeOnSuccess && !InvokeOnError && !InvokeOnCancel)) {
        return STATUS_INVALID_PARAMETER;
    }
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp);
    if (!HostIrp || HostIrp->CurrentLocation <= 1)
        return STATUS_INVALID_PARAMETER;
    if (!IoReferenceDeviceIfValid((uint64_t)DeviceObject))
        return STATUS_INVALID_PARAMETER;

    uint64_t NextSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION);
    auto* NextSp = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(NextSlotUc);
    if (!NextSp) {
        IoDereferenceDeviceIfValid((uint64_t)DeviceObject);
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t PrevDevUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gSafeCompletionMu);
        auto It = gSafeCompletionDevMap.find(NextSlotUc);
        if (It != gSafeCompletionDevMap.end()) {
            PrevDevUc = It->second;
        }
        gSafeCompletionDevMap[NextSlotUc] = (uint64_t)DeviceObject;
    }
    if (PrevDevUc) {
        IoDereferenceDeviceIfValid(PrevDevUc);
    }

    NextSp->CompletionRoutine = CompletionRoutine;
    NextSp->Context = Context;
    NextSp->Control =
        (InvokeOnSuccess ? 0x40u : 0u) |
        (InvokeOnError   ? 0x80u : 0u) |
        (InvokeOnCancel  ? 0x20u : 0u);
    return STATUS_SUCCESS;
}

uint64_t IoConsumeCompletionDeviceOverride(uint64_t SlotUc) {
    if (!SlotUc)
        return 0;
    std::lock_guard<std::mutex> Guard(gSafeCompletionMu);
    auto It = gSafeCompletionDevMap.find(SlotUc);
    if (It == gSafeCompletionDevMap.end())
        return 0;
    uint64_t DevUc = It->second;
    gSafeCompletionDevMap.erase(It);
    return DevUc;
}

void IoPurgeCompletionOverridesForIrp(uint64_t IrpUc, uint64_t IrpByteSize) {
    if (!IrpUc || !IrpByteSize)
        return;
    std::vector<uint64_t> StaleDevs;
    {
        std::lock_guard<std::mutex> Guard(gSafeCompletionMu);
        for (auto It = gSafeCompletionDevMap.begin(); It != gSafeCompletionDevMap.end(); ) {
            if (It->first >= IrpUc && It->first < IrpUc + IrpByteSize) {
                StaleDevs.push_back(It->second);
                It = gSafeCompletionDevMap.erase(It);
            } else {
                ++It;
            }
        }
    }
    for (uint64_t DevUc : StaleDevs) {
        IoDereferenceDeviceIfValid(DevUc);
    }
}

void IoResetCancelAndCompletionState() {
    gCancelSpinLockDepth = 0u;
    gCancelSpinLockOwnerTid.store(0u, std::memory_order_release);
    gCancelSpinLockHeld.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> Guard(gSafeCompletionMu);
    gSafeCompletionDevMap.clear();
}

