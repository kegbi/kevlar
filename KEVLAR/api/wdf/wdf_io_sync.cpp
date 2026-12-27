#include "include/common.h"
#include "api/wdf/wdf_loader.h"
#include "api/wdf/wdf_func_enum.h"
#include "api/io/io_device.h"
#include "api/ke/ke_event.h"
#include "api/ke/ke_sync.h"
#include "api/ke/ke_timer.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "include/ntoskrnl_struct.h"
#include <cstring>
#include <vector>

namespace {

constexpr NTSTATUS kStatusNoMoreEntries = (NTSTATUS)0x8000001AL;
constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusInvalidDeviceRequest = (NTSTATUS)0xC0000010L;
constexpr NTSTATUS kStatusNoSuchDevice = (NTSTATUS)0xC000000EL;
constexpr uint32_t kStatusPending = 0x00000103u;
constexpr uint32_t kDispatchManual = 3u;
constexpr uint32_t kWdfReqTypeRead = 3u;
constexpr uint32_t kWdfReqTypeWrite = 4u;
constexpr uint32_t kWdfReqTypeDeviceControl = 14u;
constexpr uint32_t kWdfReqTypeInternalDeviceControl = 15u;
constexpr uint32_t kWdfReqTypeCreate = 1u;
constexpr uint32_t kWdfReqTypeClose = 2u;
constexpr uint32_t kWdfReqTypeCleanup = 18u;

struct WDF_IO_QUEUE_CONFIG_X64 {
    uint32_t Size;
    uint32_t DispatchType;
    uint32_t PowerManaged;
    uint8_t AllowZeroLengthRequests;
    uint8_t DefaultQueue;
    uint8_t Pad0[2];
    uint64_t EvtIoDefault;
    uint64_t EvtIoRead;
    uint64_t EvtIoWrite;
    uint64_t EvtIoDeviceControl;
    uint64_t EvtIoInternalDeviceControl;
    uint64_t EvtIoStop;
    uint64_t EvtIoResume;
    uint64_t EvtIoCanceledOnQueue;
};
static_assert(offsetof(WDF_IO_QUEUE_CONFIG_X64, EvtIoDefault) == 0x10, "EvtIoDefault offset");
static_assert(offsetof(WDF_IO_QUEUE_CONFIG_X64, EvtIoDeviceControl) == 0x28, "EvtIoDeviceControl offset");

struct WDF_REQUEST_PARAMETERS_X64 {
    uint16_t Size;
    uint8_t MinorFunction;
    uint8_t Pad0;
    uint32_t Type;
    uint64_t Arg0;
    uint64_t Arg1;
    uint64_t Arg2;
    uint64_t Arg3;
};
static_assert(sizeof(WDF_REQUEST_PARAMETERS_X64) == 0x28, "WDF_REQUEST_PARAMETERS_X64 size");
static_assert(offsetof(WDF_REQUEST_PARAMETERS_X64, Type) == 0x04, "Type offset");
static_assert(offsetof(WDF_REQUEST_PARAMETERS_X64, Arg2) == 0x18, "Arg2 offset");

struct WDF_MEMORY_DESCRIPTOR_X64 {
    uint32_t Type; // 1=Buffer, 2=Mdl, 3=Handle
    uint32_t Pad0;
    uint64_t Ptr;
    uint32_t Length;
    uint32_t Pad1;
};

bool ExtractRequestBuffers(
    const WdfInternal::WdfObjectRecord& Req, bool IsOutput, uint64_t& OutBufUc, uint32_t& OutLen) {
    OutBufUc = 0;
    OutLen = 0;
    if (!Req.IrpUc) {
        if (Req.ReqFormatBufUc) {
            OutBufUc = Req.ReqFormatBufUc;
            OutLen = Req.ReqFormatBufLen;
            return true;
        }
        return false;
    }
    auto* Irp = (_IRP*)UnicornMem::UcToHost(Req.IrpUc);
    if (!Irp) return false;
    auto* Sl = Irp->Tail.Overlay.CurrentStackLocation
        ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost((uint64_t)Irp->Tail.Overlay.CurrentStackLocation)
        : nullptr;
    UCHAR Mj = Sl ? Sl->MajorFunction : Req.ReqMajorFunction;
    if (Mj == 0x0E || Mj == 0x0F) {
        uint32_t Code = Sl ? Sl->Parameters.DeviceIoControl.IoControlCode : Req.ReqIoctlCode;
        uint32_t Method = Code & 3u;
        uint32_t Len = IsOutput ? (Sl ? Sl->Parameters.DeviceIoControl.OutputBufferLength : Req.ReqOutputLen)
                                : (Sl ? Sl->Parameters.DeviceIoControl.InputBufferLength : Req.ReqInputLen);
        OutLen = Len;
        if (Method == 0) {
            OutBufUc = (uint64_t)Irp->AssociatedIrp.SystemBuffer;
        } else if (Method == 1 || Method == 2) {
            if (!IsOutput) {
                OutBufUc = (uint64_t)Irp->AssociatedIrp.SystemBuffer;
            } else if (Irp->MdlAddress) {
                auto* Mdl = (PMDL)UnicornMem::UcToHost((uint64_t)Irp->MdlAddress);
                OutBufUc = Mdl ? (uint64_t)Mdl->MappedSystemVa : (uint64_t)Irp->UserBuffer;
            } else {
                OutBufUc = (uint64_t)Irp->UserBuffer;
            }
        } else {
            OutBufUc = IsOutput ? (uint64_t)Irp->UserBuffer
                                : (Sl ? (uint64_t)Sl->Parameters.DeviceIoControl.Type3InputBuffer : 0ULL);
        }
        return OutBufUc != 0 || Len == 0;
    }
    OutLen = (Mj == 0x04) ? (Sl ? Sl->Parameters.Write.Length : Req.ReqInputLen)
                          : (Sl ? Sl->Parameters.Read.Length : Req.ReqOutputLen);
    if (Irp->AssociatedIrp.SystemBuffer) {
        OutBufUc = (uint64_t)Irp->AssociatedIrp.SystemBuffer;
    } else if (Irp->MdlAddress) {
        auto* Mdl = (PMDL)UnicornMem::UcToHost((uint64_t)Irp->MdlAddress);
        OutBufUc = Mdl ? (uint64_t)Mdl->MappedSystemVa : (uint64_t)Irp->UserBuffer;
    } else {
        OutBufUc = (uint64_t)Irp->UserBuffer;
    }
    return OutBufUc != 0 || OutLen == 0;
}

uint32_t WdmMajorToWdfType(UCHAR Mj) {
    switch (Mj) {
    case 0x00: return kWdfReqTypeCreate;
    case 0x02: return kWdfReqTypeClose;
    case 0x03: return kWdfReqTypeRead;
    case 0x04: return kWdfReqTypeWrite;
    case 0x0E: return kWdfReqTypeDeviceControl;
    case 0x0F: return kWdfReqTypeInternalDeviceControl;
    case 0x12: return kWdfReqTypeCleanup;
    default: return 0;
    }
}

void CompleteWdfRequestInternal(uint64_t ReqHandle, NTSTATUS Status, uint64_t Info, bool HasExplicitInfo) {
    uint64_t IrpUc = 0;
    uint64_t FinalInfo = Info;
    bool Already = false;
    bool OwnsIrp = false;
    WdfInternal::AccessObject(ReqHandle, [&](WdfInternal::WdfObjectRecord& Rec) {
        if (Rec.ReqCompleted) { Already = true; return; }
        Rec.ReqCompleted = 1;
        Rec.ReqCompletionStatus = Status;
        if (HasExplicitInfo) Rec.ReqInformation = Info;
        else FinalInfo = Rec.ReqInformation;
        IrpUc = Rec.IrpUc;
        OwnsIrp = (Rec.ReqOwnsIrp != 0);
    });
    if (Already) return;
    if (IrpUc) {
        if (auto* Irp = (_IRP*)UnicornMem::UcToHost(IrpUc)) {
            Irp->IoStatus.Status = Status;
            Irp->IoStatus.Information = FinalInfo;
        }
        if (!OwnsIrp) {
            h_IofCompleteRequest((void*)IrpUc, 0);
        }
    }
}

// ---------- I/O Queue APIs ----------

NTSTATUS h_WdfIoQueueCreate(
    uint64_t Globals, uint64_t Device, uint64_t ConfigVa, uint64_t AttrsVa, uint64_t QueueOutVa) {
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (!Uc || !Device || !ConfigVa) return STATUS_INVALID_PARAMETER;
    WDF_IO_QUEUE_CONFIG_X64 Cfg{};
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, ConfigVa, &Sz, sizeof(Sz)) || Sz < 0x18u) return STATUS_INVALID_PARAMETER;
    UnicornMem::ReadGuestBytes(Uc, ConfigVa, &Cfg, (Sz < sizeof(Cfg)) ? Sz : sizeof(Cfg));

    NTSTATUS St = STATUS_SUCCESS;
    uint64_t QH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::IoQueue, Globals, AttrsVa, Device, &St,
        [&](WdfInternal::WdfObjectRecord& Rec) {
            Rec.QueueDevHandle = Device;
            Rec.QueueDispatchType = Cfg.DispatchType ? Cfg.DispatchType : 1u;
            Rec.QueuePowerManaged = Cfg.PowerManaged;
            Rec.QueueIsDefault = Cfg.DefaultQueue;
            Rec.QueueStarted = 1;
            Rec.EvtIoDefault = Cfg.EvtIoDefault;
            Rec.EvtIoRead = Cfg.EvtIoRead;
            Rec.EvtIoWrite = Cfg.EvtIoWrite;
            Rec.EvtIoDeviceControl = Cfg.EvtIoDeviceControl;
            Rec.EvtIoInternalDeviceControl = Cfg.EvtIoInternalDeviceControl;
            Rec.EvtIoStop = Cfg.EvtIoStop;
            Rec.EvtIoResume = Cfg.EvtIoResume;
            Rec.EvtIoCanceledOnQueue = Cfg.EvtIoCanceledOnQueue;
        });
    if (St < 0 || !QH) return St < 0 ? St : kStatusInsufficientResources;

    if (Cfg.DefaultQueue) {
        WdfInternal::AccessObject(Device, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.DefaultQueueHandle = QH; });
    }
    if (QueueOutVa) UnicornMem::WriteGuestBytes(Uc, QueueOutVa, &QH, sizeof(QH));
    Logger::Log("{GRN}[WDF] WdfIoQueueCreate: q=0x%llx dev=0x%llx disp=%u def=%u ioctlCb=0x%llx{RESET}\n",
        QH, Device, Cfg.DispatchType, (unsigned)Cfg.DefaultQueue, Cfg.EvtIoDeviceControl);
    return STATUS_SUCCESS;
}

uint64_t h_WdfIoQueueGetDevice(uint64_t Globals, uint64_t Queue) {
    (void)Globals;
    uint64_t Dev = 0;
    WdfInternal::AccessObjectConst(Queue, [&](const WdfInternal::WdfObjectRecord& Rec) { Dev = Rec.QueueDevHandle; });
    return Dev;
}
uint32_t h_WdfIoQueueGetState(uint64_t Globals, uint64_t Queue, uint64_t QueueReqsVa, uint64_t DriverReqsVa) {
    (void)Globals;
    uint32_t Pending = 0;
    uint8_t Started = 0, Purged = 0;
    WdfInternal::AccessObjectConst(Queue, [&](const WdfInternal::WdfObjectRecord& Rec) {
        Pending = (uint32_t)Rec.PendingRequests.size();
        Started = Rec.QueueStarted;
        Purged = Rec.QueuePurged;
    });
    uc_engine* Uc = WdfInternal::CurrentUc();
    if (QueueReqsVa) UnicornMem::WriteGuestBytes(Uc, QueueReqsVa, &Pending, sizeof(Pending));
    uint32_t Zero = 0;
    if (DriverReqsVa) UnicornMem::WriteGuestBytes(Uc, DriverReqsVa, &Zero, sizeof(Zero));
    uint32_t State = 0;
    if (Started) State |= 0x01u; // WdfIoQueueAcceptRequests
    if (Started) State |= 0x02u; // WdfIoQueueDispatchRequests
    if (Pending == 0) State |= 0x04u; // WdfIoQueueNoRequests
    if (Purged) State |= 0x10u;
    return State;
}
void h_WdfIoQueueStart(uint64_t Globals, uint64_t Queue) {
    (void)Globals;
    WdfInternal::AccessObject(Queue, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.QueueStarted = 1; Rec.QueuePurged = 0; });
}
void h_WdfIoQueueStop(uint64_t Globals, uint64_t Queue, uint64_t StopCompleteCb, uint64_t Ctx) {
    (void)Globals;
    WdfInternal::AccessObject(Queue, [&](WdfInternal::WdfObjectRecord& Rec) { Rec.QueueStarted = 0; });
    if (StopCompleteCb) UnicornEmu::InvokeGuestFunction(StopCompleteCb, Queue, Ctx, 0, 0, 2, nullptr, 0);
}
void h_WdfIoQueuePurge(uint64_t Globals, uint64_t Queue, uint64_t PurgeCompleteCb, uint64_t Ctx) {
    (void)Globals;
    std::vector<uint64_t> Pending;
    WdfInternal::AccessObject(Queue, [&](WdfInternal::WdfObjectRecord& Rec) {
        Rec.QueueStarted = 0;
        Rec.QueuePurged = 1;
        Pending.assign(Rec.PendingRequests.begin(), Rec.PendingRequests.end());
        Rec.PendingRequests.clear();
    });
    for (uint64_t R : Pending) CompleteWdfRequestInternal(R, (NTSTATUS)0xC0000120L /*STATUS_CANCELLED*/, 0, true);
    if (PurgeCompleteCb) UnicornEmu::InvokeGuestFunction(PurgeCompleteCb, Queue, Ctx, 0, 0, 2, nullptr, 0);
}
NTSTATUS h_WdfIoQueueRetrieveNextRequest(uint64_t Globals, uint64_t Queue, uint64_t OutReqVa) {
    (void)Globals;
    if (!OutReqVa) return STATUS_INVALID_PARAMETER;
    uint64_t ReqH = 0;
    WdfInternal::AccessObject(Queue, [&](WdfInternal::WdfObjectRecord& Rec) {
        if (!Rec.PendingRequests.empty()) {
            ReqH = Rec.PendingRequests.front();
            Rec.PendingRequests.pop_front();
        }
    });
    if (!ReqH) return kStatusNoMoreEntries;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutReqVa, &ReqH, sizeof(ReqH))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Request & IoTarget APIs ----------

void h_WdfRequestComplete(uint64_t Globals, uint64_t Req, NTSTATUS Status) {
    (void)Globals;
    CompleteWdfRequestInternal(Req, Status, 0, false);
}
void h_WdfRequestCompleteWithInformation(uint64_t Globals, uint64_t Req, NTSTATUS Status, uint64_t Info) {
    (void)Globals;
    CompleteWdfRequestInternal(Req, Status, Info, true);
}
NTSTATUS h_WdfRequestRetrieveInputBuffer(uint64_t Globals, uint64_t Req, uint64_t MinLen, uint64_t BufOutVa, uint64_t LenOutVa) {
    (void)Globals;
    if (!BufOutVa) return STATUS_INVALID_PARAMETER;
    WdfInternal::WdfObjectRecord Copy{};
    if (!WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Copy = R; })) return STATUS_INVALID_HANDLE;
    uint64_t BufUc = 0; uint32_t Len = 0;
    if (!ExtractRequestBuffers(Copy, false, BufUc, Len)) return kStatusInvalidDeviceRequest;
    if (Len < MinLen) return kStatusBufferTooSmall;
    uc_engine* Uc = WdfInternal::CurrentUc();
    UnicornMem::WriteGuestBytes(Uc, BufOutVa, &BufUc, sizeof(BufUc));
    if (LenOutVa) { uint64_t L64 = Len; UnicornMem::WriteGuestBytes(Uc, LenOutVa, &L64, sizeof(L64)); }
    return STATUS_SUCCESS;
}
NTSTATUS h_WdfRequestRetrieveOutputBuffer(uint64_t Globals, uint64_t Req, uint64_t MinLen, uint64_t BufOutVa, uint64_t LenOutVa) {
    (void)Globals;
    if (!BufOutVa) return STATUS_INVALID_PARAMETER;
    WdfInternal::WdfObjectRecord Copy{};
    if (!WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Copy = R; })) return STATUS_INVALID_HANDLE;
    uint64_t BufUc = 0; uint32_t Len = 0;
    if (!ExtractRequestBuffers(Copy, true, BufUc, Len)) return kStatusInvalidDeviceRequest;
    if (Len < MinLen) return kStatusBufferTooSmall;
    uc_engine* Uc = WdfInternal::CurrentUc();
    UnicornMem::WriteGuestBytes(Uc, BufOutVa, &BufUc, sizeof(BufUc));
    if (LenOutVa) { uint64_t L64 = Len; UnicornMem::WriteGuestBytes(Uc, LenOutVa, &L64, sizeof(L64)); }
    return STATUS_SUCCESS;
}
NTSTATUS h_WdfRequestRetrieveBufferMem(uint64_t Globals, uint64_t Req, bool IsOutput, uint64_t MemOutVa) {
    if (!MemOutVa) return STATUS_INVALID_PARAMETER;
    WdfInternal::WdfObjectRecord Copy{};
    if (!WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Copy = R; })) return STATUS_INVALID_HANDLE;
    uint64_t Cached = IsOutput ? Copy.ReqOutputMemHandle : Copy.ReqInputMemHandle;
    if (!Cached) {
        uint64_t BufUc = 0; uint32_t Len = 0;
        if (!ExtractRequestBuffers(Copy, IsOutput, BufUc, Len) || !BufUc) return kStatusInvalidDeviceRequest;
        NTSTATUS St = STATUS_SUCCESS;
        Cached = WdfInternal::CreateObject(
            WdfInternal::WdfObjKind::Memory, Globals, 0, Req, &St,
            [&](WdfInternal::WdfObjectRecord& Rec) { Rec.MemBufUc = BufUc; Rec.MemSize = Len; Rec.MemOwnsBuf = 0; });
        if (!Cached) return kStatusInsufficientResources;
        WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& Rec) {
            if (IsOutput) Rec.ReqOutputMemHandle = Cached; else Rec.ReqInputMemHandle = Cached;
        });
    }
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), MemOutVa, &Cached, sizeof(Cached))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
NTSTATUS h_WdfRequestRetrieveInputMemory(uint64_t Globals, uint64_t Req, uint64_t MemOutVa) {
    return h_WdfRequestRetrieveBufferMem(Globals, Req, false, MemOutVa);
}
NTSTATUS h_WdfRequestRetrieveOutputMemory(uint64_t Globals, uint64_t Req, uint64_t MemOutVa) {
    return h_WdfRequestRetrieveBufferMem(Globals, Req, true, MemOutVa);
}
void h_WdfRequestGetParameters(uint64_t Globals, uint64_t Req, uint64_t ParamsVa) {
    (void)Globals;
    if (!ParamsVa) return;
    WdfInternal::WdfObjectRecord Copy{};
    if (!WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Copy = R; })) return;
    WDF_REQUEST_PARAMETERS_X64 P{};
    P.Size = sizeof(P);
    P.MinorFunction = Copy.ReqMinorFunction;
    P.Type = WdmMajorToWdfType(Copy.ReqMajorFunction);
    if (Copy.ReqMajorFunction == 0x0E || Copy.ReqMajorFunction == 0x0F) {
        P.Arg0 = Copy.ReqOutputLen;
        P.Arg1 = Copy.ReqInputLen;
        P.Arg2 = Copy.ReqIoctlCode;
    } else if (Copy.ReqMajorFunction == 0x03) {
        P.Arg0 = Copy.ReqOutputLen;
    } else if (Copy.ReqMajorFunction == 0x04) {
        P.Arg0 = Copy.ReqInputLen;
    }
    UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), ParamsVa, &P, sizeof(P));
}
uint64_t h_WdfRequestGetFileObject(uint64_t Globals, uint64_t Req) {
    (void)Globals; uint64_t Fo = 0;
    WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Fo = R.ReqFileObject; });
    return Fo;
}
uint64_t h_WdfRequestGetIoQueue(uint64_t Globals, uint64_t Req) {
    (void)Globals; uint64_t Q = 0;
    WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Q = R.ReqQueueHandle; });
    return Q;
}
void h_WdfRequestSetInformation(uint64_t Globals, uint64_t Req, uint64_t Info) {
    (void)Globals;
    WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& R) { R.ReqInformation = Info; });
}
uint64_t h_WdfRequestGetInformation(uint64_t Globals, uint64_t Req) {
    (void)Globals; uint64_t Info = 0;
    WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Info = R.ReqInformation; });
    return Info;
}
uint64_t h_WdfRequestWdmGetIrp(uint64_t Globals, uint64_t Req) {
    (void)Globals; uint64_t Irp = 0;
    WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { Irp = R.IrpUc; });
    return Irp;
}
void h_WdfRequestMarkCancelable(uint64_t Globals, uint64_t Req, uint64_t EvtCancel) {
    (void)Globals;
    WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& R) { R.ReqCancelable = 1; R.ReqEvtCancel = EvtCancel; });
}
NTSTATUS h_WdfRequestUnmarkCancelable(uint64_t Globals, uint64_t Req) {
    (void)Globals;
    WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& R) { R.ReqCancelable = 0; R.ReqEvtCancel = 0; });
    return STATUS_SUCCESS;
}
NTSTATUS h_WdfRequestCreate(uint64_t Globals, uint64_t AttrsVa, uint64_t IoTarget, uint64_t OutReqVa) {
    (void)IoTarget;
    if (!OutReqVa) return STATUS_INVALID_PARAMETER;
    NTSTATUS St = STATUS_SUCCESS;
    uint64_t RH = WdfInternal::CreateObject(
        WdfInternal::WdfObjKind::Request, Globals, AttrsVa, 0, &St,
        [](WdfInternal::WdfObjectRecord& R) { R.ReqOwnsIrp = 1; });
    if (St < 0 || !RH) return St < 0 ? St : kStatusInsufficientResources;
    return UnicornMem::WriteGuestBytes(WdfInternal::CurrentUc(), OutReqVa, &RH, sizeof(RH))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
uint8_t h_WdfRequestSend(uint64_t Globals, uint64_t Req, uint64_t IoTarget, uint64_t OptionsVa) {
    (void)Globals; (void)OptionsVa;
    uint64_t DevUc = 0, IrpUc = 0;
    WdfInternal::AccessObjectConst(IoTarget, [&](const WdfInternal::WdfObjectRecord& R) { DevUc = R.DevObjUc; });
    WdfInternal::AccessObjectConst(Req, [&](const WdfInternal::WdfObjectRecord& R) { IrpUc = R.IrpUc; });
    if (!DevUc || !IrpUc) return 0;
    NTSTATUS St = h_IofCallDriver((_DEVICE_OBJECT*)DevUc, (void*)IrpUc);
    WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& R) { R.ReqCompletionStatus = St; });
    return 1;
}

NTSTATUS h_WdfIoTargetFormatRequestForIoctl(
    uint64_t Globals, uint64_t IoTarget, uint64_t Req, uint32_t IoctlCode,
    uint64_t InMem, uint64_t InOff, uint64_t OutMem, uint64_t OutOff) {
    (void)Globals; (void)IoTarget; (void)InOff; (void)OutOff;
    uint64_t BufUc = 0; uint32_t Len = 0;
    uint64_t TargetMem = OutMem ? OutMem : InMem;
    if (TargetMem) {
        WdfInternal::AccessObjectConst(TargetMem, [&](const WdfInternal::WdfObjectRecord& R) {
            BufUc = R.MemBufUc; Len = (uint32_t)R.MemSize;
        });
    }
    WdfInternal::AccessObject(Req, [&](WdfInternal::WdfObjectRecord& R) {
        R.ReqMajorFunction = 0x0E;
        R.ReqIoctlCode = IoctlCode;
        R.ReqFormatBufUc = BufUc;
        R.ReqFormatBufLen = Len;
    });
    return STATUS_SUCCESS;
}

NTSTATUS h_WdfIoTargetSendIoctlSynchronously(
    uint64_t Globals, uint64_t IoTarget, uint64_t Req, uint32_t IoctlCode,
    uint64_t InDescVa, uint64_t OutDescVa, uint64_t OptsVa, uint64_t BytesReturnedVa) {
    (void)Globals; (void)Req; (void)OptsVa;
    uc_engine* Uc = WdfInternal::CurrentUc();
    uint64_t DevObjUc = 0;
    WdfInternal::AccessObjectConst(IoTarget, [&](const WdfInternal::WdfObjectRecord& R) { DevObjUc = R.DevObjUc; });
    if (!DevObjUc) return kStatusNoSuchDevice;

    auto ReadDesc = [&](uint64_t Va, uint64_t& OutBuf, uint32_t& OutLen) {
        OutBuf = 0; OutLen = 0;
        if (!Va) return;
        WDF_MEMORY_DESCRIPTOR_X64 D{};
        if (!UnicornMem::ReadGuestBytes(Uc, Va, &D, sizeof(D))) return;
        if (D.Type == 1) { OutBuf = D.Ptr; OutLen = D.Length; }
        else if (D.Type == 3 && D.Ptr) {
            WdfInternal::AccessObjectConst(D.Ptr, [&](const WdfInternal::WdfObjectRecord& R) {
                OutBuf = R.MemBufUc; OutLen = (uint32_t)R.MemSize;
            });
        }
    };
    uint64_t InBuf = 0, OutBuf = 0; uint32_t InLen = 0, OutLen = 0;
    ReadDesc(InDescVa, InBuf, InLen);
    ReadDesc(OutDescVa, OutBuf, OutLen);

    uint64_t IrpUc = (uint64_t)h_IoBuildDeviceIoControlRequest(
        IoctlCode, (_DEVICE_OBJECT*)DevObjUc, (PVOID)InBuf, InLen, (PVOID)OutBuf, OutLen, FALSE, nullptr, nullptr);
    if (!IrpUc) return kStatusInsufficientResources;
    NTSTATUS St = h_IofCallDriver((_DEVICE_OBJECT*)DevObjUc, (void*)IrpUc);
    uint64_t Info = 0;
    if (auto* Irp = (_IRP*)UnicornMem::UcToHost(IrpUc)) Info = Irp->IoStatus.Information;
    if (BytesReturnedVa) UnicornMem::WriteGuestBytes(Uc, BytesReturnedVa, &Info, sizeof(Info));
    return St;
}

} // namespace

namespace WdfInternal {

NTSTATUS DispatchWdmIrpToWdfQueue(uint64_t DevObjUc, uint64_t IrpUc) {
    uint64_t DevHandle = LookupWdfDeviceForWdm(DevObjUc);
    if (!DevHandle || !IrpUc) return kStatusNoSuchDevice;

    auto* Irp = (_IRP*)UnicornMem::UcToHost(IrpUc);
    if (!Irp || !Irp->Tail.Overlay.CurrentStackLocation) return kStatusInvalidDeviceRequest;
    auto* Sl = (_IO_STACK_LOCATION*)UnicornMem::UcToHost((uint64_t)Irp->Tail.Overlay.CurrentStackLocation);
    if (!Sl) return kStatusInvalidDeviceRequest;

    UCHAR Mj = Sl->MajorFunction;
    uint64_t WdmFoUc = (uint64_t)Sl->FileObject;
    uint64_t BindGlobals = 0, QueueH = 0;
    uint64_t EvtCreate = 0, EvtClose = 0, EvtCleanup = 0;
    AccessObjectConst(DevHandle, [&](const WdfObjectRecord& R) {
        BindGlobals = R.BindGlobals;
        QueueH = R.DefaultQueueHandle;
        EvtCreate = R.EvtDeviceFileCreate;
        EvtClose = R.EvtFileClose;
        EvtCleanup = R.EvtFileCleanup;
    });
    const bool HasFoConfig = (EvtCreate != 0 || EvtClose != 0 || EvtCleanup != 0);

    if (HasFoConfig) {
        if (Mj == 0x00) {
            uint64_t WdfFo = MapOrCreateWdfFileObject(DevHandle, WdmFoUc);
            if (EvtCreate) {
                NTSTATUS ReqSt = STATUS_SUCCESS;
                uint64_t ReqH = CreateObject(
                    WdfObjKind::Request, BindGlobals, 0, QueueH ? QueueH : DevHandle, &ReqSt,
                    [&](WdfObjectRecord& R) {
                        R.IrpUc = IrpUc;
                        R.ReqDevHandle = DevHandle;
                        R.ReqQueueHandle = QueueH;
                        R.ReqFileObject = WdfFo;
                        R.ReqMajorFunction = Mj;
                        R.ReqMinorFunction = Sl->MinorFunction;
                    });
                if (!ReqH) return kStatusInsufficientResources;
                // Invoked strictly outside all mutexes.
                UnicornEmu::InvokeGuestFunction(EvtCreate, DevHandle, ReqH, WdfFo, 0, 3, nullptr, 0);
                bool Completed = false;
                NTSTATUS FinalSt = (NTSTATUS)kStatusPending;
                AccessObjectConst(ReqH, [&](const WdfObjectRecord& R) {
                    Completed = (R.ReqCompleted != 0);
                    if (Completed) FinalSt = R.ReqCompletionStatus;
                });
                return Completed ? FinalSt : (NTSTATUS)kStatusPending;
            }
        } else if (Mj == 0x12) {
            uint64_t WdfFo = LookupWdfFileObject(WdmFoUc);
            if (EvtCleanup && WdfFo) {
                // Invoked strictly outside all mutexes.
                UnicornEmu::InvokeGuestFunction(EvtCleanup, WdfFo, 0, 0, 0, 1, nullptr, 0);
                Irp->IoStatus.Status = STATUS_SUCCESS;
                Irp->IoStatus.Information = 0;
                h_IofCompleteRequest((void*)IrpUc, 0);
                return STATUS_SUCCESS;
            }
        } else if (Mj == 0x02) {
            uint64_t WdfFo = LookupWdfFileObject(WdmFoUc);
            if (WdfFo) {
                if (EvtClose) {
                    // Invoked strictly outside all mutexes.
                    UnicornEmu::InvokeGuestFunction(EvtClose, WdfFo, 0, 0, 0, 1, nullptr, 0);
                }
                UnmapWdfFileObject(WdmFoUc);
                DeleteObjectTree(WdfFo, true);
                Irp->IoStatus.Status = STATUS_SUCCESS;
                Irp->IoStatus.Information = 0;
                h_IofCompleteRequest((void*)IrpUc, 0);
                return STATUS_SUCCESS;
            }
        }
    }

    if (!QueueH) {
        if (Mj == 0x00 || Mj == 0x02 || Mj == 0x12) {
            Irp->IoStatus.Status = STATUS_SUCCESS;
            Irp->IoStatus.Information = 0;
            h_IofCompleteRequest((void*)IrpUc, 0);
            return STATUS_SUCCESS;
        }
        Irp->IoStatus.Status = kStatusInvalidDeviceRequest;
        Irp->IoStatus.Information = 0;
        h_IofCompleteRequest((void*)IrpUc, 0);
        return kStatusInvalidDeviceRequest;
    }

    WdfObjectRecord QCopy{};
    if (!AccessObjectConst(QueueH, [&](const WdfObjectRecord& R) { QCopy = R; })) return kStatusNoSuchDevice;

    NTSTATUS ReqSt = STATUS_SUCCESS;
    uint64_t ReqH = CreateObject(
        WdfObjKind::Request, BindGlobals, 0, QueueH, &ReqSt,
        [&](WdfObjectRecord& R) {
            R.IrpUc = IrpUc;
            R.ReqDevHandle = DevHandle;
            R.ReqQueueHandle = QueueH;
            uint64_t ExistingWdfFo = HasFoConfig ? LookupWdfFileObject(WdmFoUc) : 0;
            R.ReqFileObject = ExistingWdfFo ? ExistingWdfFo : WdmFoUc;
            R.ReqMajorFunction = Mj;
            R.ReqMinorFunction = Sl->MinorFunction;
            if (Mj == 0x0E || Mj == 0x0F) {
                R.ReqOutputLen = Sl->Parameters.DeviceIoControl.OutputBufferLength;
                R.ReqInputLen = Sl->Parameters.DeviceIoControl.InputBufferLength;
                R.ReqIoctlCode = Sl->Parameters.DeviceIoControl.IoControlCode;
            } else if (Mj == 0x03) {
                R.ReqOutputLen = Sl->Parameters.Read.Length;
            } else if (Mj == 0x04) {
                R.ReqInputLen = Sl->Parameters.Write.Length;
            }
        });
    if (!ReqH) return kStatusInsufficientResources;

    if (QCopy.QueueDispatchType == kDispatchManual) {
        AccessObject(QueueH, [&](WdfObjectRecord& R) { R.PendingRequests.push_back(ReqH); });
        Irp->IoStatus.Status = (NTSTATUS)kStatusPending;
        Sl->Control |= 0x01; // SL_PENDING_RETURNED
        return (NTSTATUS)kStatusPending;
    }

    uint64_t Cb = 0;
    int NumArgs = 2;
    uint64_t A1 = QueueH, A2 = ReqH, A3 = 0, A4 = 0, A5 = 0;
    if (Mj == 0x0E && QCopy.EvtIoDeviceControl) {
        Cb = QCopy.EvtIoDeviceControl; NumArgs = 5;
        A3 = Sl->Parameters.DeviceIoControl.OutputBufferLength;
        A4 = Sl->Parameters.DeviceIoControl.InputBufferLength;
        A5 = Sl->Parameters.DeviceIoControl.IoControlCode;
    } else if (Mj == 0x0F && QCopy.EvtIoInternalDeviceControl) {
        Cb = QCopy.EvtIoInternalDeviceControl; NumArgs = 5;
        A3 = Sl->Parameters.DeviceIoControl.OutputBufferLength;
        A4 = Sl->Parameters.DeviceIoControl.InputBufferLength;
        A5 = Sl->Parameters.DeviceIoControl.IoControlCode;
    } else if (Mj == 0x03 && QCopy.EvtIoRead) {
        Cb = QCopy.EvtIoRead; NumArgs = 3; A3 = Sl->Parameters.Read.Length;
    } else if (Mj == 0x04 && QCopy.EvtIoWrite) {
        Cb = QCopy.EvtIoWrite; NumArgs = 3; A3 = Sl->Parameters.Write.Length;
    } else if (QCopy.EvtIoDefault) {
        Cb = QCopy.EvtIoDefault; NumArgs = 2;
    }

    if (!Cb) {
        NTSTATUS St = (Mj == 0x00 || Mj == 0x02 || Mj == 0x12) ? STATUS_SUCCESS : kStatusInvalidDeviceRequest;
        CompleteWdfRequestInternal(ReqH, St, 0, true);
        return St;
    }

    // Invoked strictly outside all mutexes.
    UnicornEmu::InvokeGuestFunction(Cb, A1, A2, A3, A4, NumArgs, nullptr, 0, 0xFFFFFFFFu, 0x40000ULL, A5);

    bool Completed = false;
    NTSTATUS FinalSt = (NTSTATUS)kStatusPending;
    AccessObjectConst(ReqH, [&](const WdfObjectRecord& R) {
        Completed = (R.ReqCompleted != 0);
        if (Completed) FinalSt = R.ReqCompletionStatus;
    });
    return Completed ? FinalSt : (NTSTATUS)kStatusPending;
}

void ResetIoSyncState() {
    // Sync/timer/DPC/workitem state reset lives in ResetUtilSyncState().
}

void PopulateIoSyncSlots(uint64_t* S) {
    using namespace WdfFuncEnum;
    S[WdfIoQueueCreateTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueCreate", (PVOID)&h_WdfIoQueueCreate);
    S[WdfIoQueueGetDeviceTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueGetDevice", (PVOID)&h_WdfIoQueueGetDevice);
    S[WdfIoQueueGetStateTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueGetState", (PVOID)&h_WdfIoQueueGetState);
    S[WdfIoQueueStartTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueStart", (PVOID)&h_WdfIoQueueStart);
    S[WdfIoQueueStopTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueStop", (PVOID)&h_WdfIoQueueStop);
    S[WdfIoQueuePurgeTableIndex] = AllocSlotSentinel("wdf!WdfIoQueuePurge", (PVOID)&h_WdfIoQueuePurge);
    S[WdfIoQueueRetrieveNextRequestTableIndex] = AllocSlotSentinel("wdf!WdfIoQueueRetrieveNextRequest", (PVOID)&h_WdfIoQueueRetrieveNextRequest);

    S[WdfRequestCompleteTableIndex] = AllocSlotSentinel("wdf!WdfRequestComplete", (PVOID)&h_WdfRequestComplete);
    S[WdfRequestCompleteWithInformationTableIndex] = AllocSlotSentinel("wdf!WdfRequestCompleteWithInformation", (PVOID)&h_WdfRequestCompleteWithInformation);
    S[WdfRequestRetrieveInputBufferTableIndex] = AllocSlotSentinel("wdf!WdfRequestRetrieveInputBuffer", (PVOID)&h_WdfRequestRetrieveInputBuffer);
    S[WdfRequestRetrieveOutputBufferTableIndex] = AllocSlotSentinel("wdf!WdfRequestRetrieveOutputBuffer", (PVOID)&h_WdfRequestRetrieveOutputBuffer);
    S[WdfRequestRetrieveInputMemoryTableIndex] = AllocSlotSentinel("wdf!WdfRequestRetrieveInputMemory", (PVOID)&h_WdfRequestRetrieveInputMemory);
    S[WdfRequestRetrieveOutputMemoryTableIndex] = AllocSlotSentinel("wdf!WdfRequestRetrieveOutputMemory", (PVOID)&h_WdfRequestRetrieveOutputMemory);
    S[WdfRequestGetParametersTableIndex] = AllocSlotSentinel("wdf!WdfRequestGetParameters", (PVOID)&h_WdfRequestGetParameters);
    S[WdfRequestGetFileObjectTableIndex] = AllocSlotSentinel("wdf!WdfRequestGetFileObject", (PVOID)&h_WdfRequestGetFileObject);
    S[WdfRequestGetIoQueueTableIndex] = AllocSlotSentinel("wdf!WdfRequestGetIoQueue", (PVOID)&h_WdfRequestGetIoQueue);
    S[WdfRequestSetInformationTableIndex] = AllocSlotSentinel("wdf!WdfRequestSetInformation", (PVOID)&h_WdfRequestSetInformation);
    S[WdfRequestGetInformationTableIndex] = AllocSlotSentinel("wdf!WdfRequestGetInformation", (PVOID)&h_WdfRequestGetInformation);
    S[WdfRequestWdmGetIrpTableIndex] = AllocSlotSentinel("wdf!WdfRequestWdmGetIrp", (PVOID)&h_WdfRequestWdmGetIrp);
    S[WdfRequestMarkCancelableTableIndex] = AllocSlotSentinel("wdf!WdfRequestMarkCancelable", (PVOID)&h_WdfRequestMarkCancelable);
    S[WdfRequestUnmarkCancelableTableIndex] = AllocSlotSentinel("wdf!WdfRequestUnmarkCancelable", (PVOID)&h_WdfRequestUnmarkCancelable);
    S[WdfRequestCreateTableIndex] = AllocSlotSentinel("wdf!WdfRequestCreate", (PVOID)&h_WdfRequestCreate);
    S[WdfRequestSendTableIndex] = AllocSlotSentinel("wdf!WdfRequestSend", (PVOID)&h_WdfRequestSend);

    S[WdfIoTargetFormatRequestForIoctlTableIndex] = AllocSlotSentinel("wdf!WdfIoTargetFormatRequestForIoctl", (PVOID)&h_WdfIoTargetFormatRequestForIoctl);
    S[WdfIoTargetSendIoctlSynchronouslyTableIndex] = AllocSlotSentinel("wdf!WdfIoTargetSendIoctlSynchronously", (PVOID)&h_WdfIoTargetSendIoctlSynchronously);

}

} // namespace WdfInternal
