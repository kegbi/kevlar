#include "api/io/io_storage_ioctl.h"
#include "core/io/io_manager.h"
#include "core/memory/unicorn_memory.h"
#include "include/common.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint64_t kSyntheticDiskSizeBytes = 1024ULL * 1024ULL * 1024ULL * 1024ULL; // 1 TiB
constexpr uint32_t kSectorSize = 512u;
constexpr char kVendorId[] = "NVMe    ";
constexpr char kProductId[] = "Samsung SSD 980 PRO 1TB";
constexpr char kRevision[] = "5B2QGXA7";
constexpr char kSerial[] = "S5GXNF0R812345K";

std::mutex gDiskHandleMu;
std::unordered_set<uintptr_t> gDiskHandles;
std::atomic<uint64_t> gNextDiskHandle{ 0x00000000D15C0001ULL };

void WriteIosb(PVOID GuestIsb, PVOID HostIsb, uc_engine* Uc, NTSTATUS Status, ULONG_PTR Info) {
    if (HostIsb) {
        auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
        Isb->Status = Status;
        Isb->Information = Info;
    } else if (GuestIsb && Uc) {
        _IO_STATUS_BLOCK Local{};
        Local.Status = Status;
        Local.Information = Info;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)GuestIsb, &Local, sizeof(Local));
    }
}

void CopyAtaSwapped(uint8_t* Dst, size_t DstLen, const char* Src) {
    memset(Dst, ' ', DstLen);
    size_t Len = (std::min)(strlen(Src), DstLen);
    memcpy(Dst, Src, Len);
    for (size_t I = 0; I + 1 < DstLen; I += 2) {
        std::swap(Dst[I], Dst[I + 1]);
    }
}

void BuildAtaIdentify512(uint8_t Out[512]) {
    memset(Out, 0, 512);
    auto* W = (uint16_t*)Out;
    W[0] = 0x0040u;   // Fixed device
    W[1] = 16383u;    // Cylinders
    W[3] = 16u;       // Heads
    W[6] = 63u;       // Sectors per track
    CopyAtaSwapped(Out + 20, 20, kSerial);
    CopyAtaSwapped(Out + 46, 8, kRevision);
    CopyAtaSwapped(Out + 54, 40, kProductId);
    W[47] = 0x8010u;  // Max sectors per interrupt
    W[49] = 0x0F00u;  // DMA + LBA + IORDY
    W[53] = 0x0007u;  // Words 54-58, 64-70, 88 valid
    uint64_t TotalSectors = kSyntheticDiskSizeBytes / kSectorSize;
    uint32_t Lba28 = (TotalSectors > 0x0FFFFFFFULL) ? 0x0FFFFFFFu : (uint32_t)TotalSectors;
    memcpy(Out + 60 * 2, &Lba28, 4);
    W[80] = 0x07E0u;  // ATA8-ACS / ACS-2/3/4
    W[82] = 0x746Bu;  // SMART / NOP / Read/Write buffer / etc.
    W[83] = 0x7401u;  // LBA48 supported
    W[85] = 0x7469u;
    W[86] = 0x7401u;
    memcpy(Out + 100 * 2, &TotalSectors, 8);
    W[106] = 0x4000u; // 512-byte logical/physical
    W[217] = 0x0001u; // Non-rotating SSD
}

void BuildNvmeIdentifyCtrl4096(uint8_t Out[4096]) {
    memset(Out, 0, 4096);
    WriteLe<uint16_t>(Out + 0, static_cast<uint16_t>(0x144Du)); // Samsung PCI VID
    WriteLe<uint16_t>(Out + 2, static_cast<uint16_t>(0x144Du)); // SSVID
    memset(Out + 4, ' ', 20);
    memcpy(Out + 4, kSerial, (std::min)(strlen(kSerial), (size_t)20));
    memset(Out + 24, ' ', 40);
    memcpy(Out + 24, kProductId, (std::min)(strlen(kProductId), (size_t)40));
    memset(Out + 64, ' ', 8);
    memcpy(Out + 64, kRevision, (std::min)(strlen(kRevision), (size_t)8));
    Out[77] = 6u; // MDTS
    WriteLe<uint32_t>(Out + 80, static_cast<uint32_t>(0x00010300u)); // NVMe 1.3
    WriteLe<uint32_t>(Out + 516, static_cast<uint32_t>(1u)); // NN = 1 namespace
}

bool ParsePhysicalDiskIndex(const wchar_t* NtPath, uint32_t& OutIndex) {
    if (!NtPath || !NtPath[0]) return false;
    std::wstring P(NtPath);
    for (wchar_t& C : P) {
        if (C == L'/') C = L'\\';
        else C = (wchar_t)towlower(C);
    }
    auto ParseNum = [&](size_t Pos, bool MustEnd) -> bool {
        if (Pos >= P.size() || !iswdigit(P[Pos])) return false;
        uint64_t Val = 0;
        size_t End = Pos;
        while (End < P.size() && iswdigit(P[End])) {
            Val = Val * 10u + (uint64_t)(P[End] - L'0');
            if (Val > 64u) return false;
            End++;
        }
        if (MustEnd && End != P.size()) return false;
        OutIndex = (uint32_t)Val;
        return true;
    };
    const wchar_t* kPrefixes[] = { L"\\??\\physicaldrive", L"\\dosdevices\\physicaldrive", L"\\\\.\\physicaldrive" };
    for (const wchar_t* Pfx : kPrefixes) {
        size_t Len = wcslen(Pfx);
        if (P.compare(0, Len, Pfx) == 0)
            return ParseNum(Len, true);
    }
    if (P.compare(0, 16, L"\\device\\harddisk") == 0) {
        uint32_t DiskIdx = 0;
        size_t Pos = 16;
        if (Pos >= P.size() || !iswdigit(P[Pos])) return false;
        while (Pos < P.size() && iswdigit(P[Pos])) {
            DiskIdx = DiskIdx * 10u + (uint32_t)(P[Pos] - L'0');
            if (DiskIdx > 64u) return false;
            Pos++;
        }
        std::wstring Rest = P.substr(Pos);
        std::wstring DrExpected = L"\\dr" + std::to_wstring(DiskIdx);
        if (Rest == DrExpected || Rest == L"\\partition0") {
            OutIndex = DiskIdx;
            return true;
        }
    }
    return false;
}

NTSTATUS HandleStorageQueryProperty(const std::vector<uint8_t>& In, std::vector<uint8_t>& OutPayload) {
    if (In.size() < 8u) return (NTSTATUS)0xC000000DL;
    uint32_t PropId = 0, QueryType = 0;
    memcpy(&PropId, In.data() + 0, 4);
    memcpy(&QueryType, In.data() + 4, 4);
    if (QueryType == 1u /*PropertyExistsQuery*/) {
        // StorageDeviceProperty(0), Adapter(1), DeviceId(2), SeekPenalty(7), Trim(8), ProtocolSpecific(49/50)
        bool Exists = (PropId == 0u || PropId == 1u || PropId == 2u || PropId == 7u || PropId == 8u || PropId == 49u || PropId == 50u);
        if (!Exists) return (NTSTATUS)0xC00000BBu; // STATUS_NOT_SUPPORTED
        OutPayload.assign(8u, 0);
        uint32_t Ver = 8u, Sz = 8u;
        memcpy(OutPayload.data() + 0, &Ver, 4);
        memcpy(OutPayload.data() + 4, &Sz, 4);
        return STATUS_SUCCESS;
    }
    if (PropId == 0u /*StorageDeviceProperty*/) {
        const size_t VendorLen = sizeof(kVendorId);
        const size_t ProdLen = sizeof(kProductId);
        const size_t RevLen = sizeof(kRevision);
        const size_t SerialLen = sizeof(kSerial);
        const uint32_t VendorOff = 40u;
        const uint32_t ProdOff = VendorOff + (uint32_t)VendorLen;
        const uint32_t RevOff = ProdOff + (uint32_t)ProdLen;
        const uint32_t SerialOff = RevOff + (uint32_t)RevLen;
        const uint32_t Total = SerialOff + (uint32_t)SerialLen;
        OutPayload.assign(Total, 0);
        WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(40u));       // Version
        WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(Total));     // Size
        OutPayload[8] = 0u;                              // DeviceType = DIRECT_ACCESS_DEVICE
        OutPayload[11] = 1u;                             // CommandQueueing
        WriteLe<uint32_t>(OutPayload.data() + 12, static_cast<uint32_t>(VendorOff));
        WriteLe<uint32_t>(OutPayload.data() + 16, static_cast<uint32_t>(ProdOff));
        WriteLe<uint32_t>(OutPayload.data() + 20, static_cast<uint32_t>(RevOff));
        WriteLe<uint32_t>(OutPayload.data() + 24, static_cast<uint32_t>(SerialOff));
        WriteLe<uint32_t>(OutPayload.data() + 28, static_cast<uint32_t>(0x11u));    // BusTypeNvme
        memcpy(OutPayload.data() + VendorOff, kVendorId, VendorLen);
        memcpy(OutPayload.data() + ProdOff, kProductId, ProdLen);
        memcpy(OutPayload.data() + RevOff, kRevision, RevLen);
        memcpy(OutPayload.data() + SerialOff, kSerial, SerialLen);
        return STATUS_SUCCESS;
    }
    if (PropId == 1u /*StorageAdapterProperty*/) {
        OutPayload.assign(32u, 0);
        WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(32u));
        WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(32u));
        WriteLe<uint32_t>(OutPayload.data() + 8, static_cast<uint32_t>(0x100000u)); // MaxTransferLength (1 MiB)
        WriteLe<uint32_t>(OutPayload.data() + 12, static_cast<uint32_t>(256u));     // MaxPhysicalPages
        WriteLe<uint32_t>(OutPayload.data() + 16, static_cast<uint32_t>(3u));       // AlignmentMask
        OutPayload[22] = 1u;                             // CommandQueueing
        OutPayload[25] = 0x11u;                          // BusTypeNvme
        return STATUS_SUCCESS;
    }
    if (PropId == 2u /*StorageDeviceIdProperty*/) {
        static const uint8_t kNguid[16] = { 0x00, 0x25, 0x38, 0xB8, 0x11, 0x40, 0x5A, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
        const uint32_t Total = 12u + 16u + 16u;
        OutPayload.assign(Total, 0);
        WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(12u));
        WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(Total));
        WriteLe<uint32_t>(OutPayload.data() + 8, static_cast<uint32_t>(1u)); // NumberOfIdentifiers
        WriteLe<uint32_t>(OutPayload.data() + 12, static_cast<uint32_t>(1u)); // CodeSetBinary
        WriteLe<uint32_t>(OutPayload.data() + 16, static_cast<uint32_t>(2u)); // TypeEUI64
        WriteLe<uint16_t>(OutPayload.data() + 20, static_cast<uint16_t>(16u));
        WriteLe<uint16_t>(OutPayload.data() + 22, static_cast<uint16_t>(28u));
        WriteLe<uint32_t>(OutPayload.data() + 24, static_cast<uint32_t>(1u)); // AssociationDevice
        memcpy(OutPayload.data() + 28, kNguid, sizeof(kNguid));
        return STATUS_SUCCESS;
    }
    if (PropId == 7u /*StorageDeviceSeekPenaltyProperty*/) {
        OutPayload.assign(8u, 0);
        WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(8u));
        WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(8u));
        return STATUS_SUCCESS;
    }
    if (PropId == 8u /*StorageDeviceTrimProperty*/) {
        OutPayload.assign(12u, 0);
        WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(12u));
        WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(12u));
        OutPayload[8] = 1u; // TrimEnabled
        return STATUS_SUCCESS;
    }
    if ((PropId == 49u || PropId == 50u) && In.size() >= 28u) {
        uint32_t ProtoType = 0, DataType = 0;
        memcpy(&ProtoType, In.data() + 8, 4);
        memcpy(&DataType, In.data() + 12, 4);
        if (ProtoType == 3u /*ProtocolTypeNvme*/ && DataType == 1u /*NVMeDataTypeIdentify*/) {
            const uint32_t HdrSz = 48u;
            const uint32_t DataSz = 4096u;
            OutPayload.assign(HdrSz + DataSz, 0);
            WriteLe<uint32_t>(OutPayload.data() + 0, static_cast<uint32_t>(HdrSz));
            WriteLe<uint32_t>(OutPayload.data() + 4, static_cast<uint32_t>(HdrSz + DataSz));
            WriteLe<uint32_t>(OutPayload.data() + 8, static_cast<uint32_t>(3u));
            WriteLe<uint32_t>(OutPayload.data() + 12, static_cast<uint32_t>(1u));
            WriteLe<uint32_t>(OutPayload.data() + 24, static_cast<uint32_t>(40u));     // ProtocolDataOffset from ProtocolData
            WriteLe<uint32_t>(OutPayload.data() + 28, static_cast<uint32_t>(DataSz));
            BuildNvmeIdentifyCtrl4096(OutPayload.data() + HdrSz);
            return STATUS_SUCCESS;
        }
    }
    return (NTSTATUS)0xC00000BBu; // STATUS_NOT_SUPPORTED
}

void BuildDiskGeometry(uint8_t Out[24]) {
    memset(Out, 0, 24);
    uint64_t Cyl = kSyntheticDiskSizeBytes / (255ULL * 63ULL * kSectorSize);
    WriteLe<uint64_t>(Out + 0, static_cast<uint64_t>(Cyl));
    WriteLe<uint32_t>(Out + 8, static_cast<uint32_t>(12u)); // FixedMedia
    WriteLe<uint32_t>(Out + 12, static_cast<uint32_t>(255u));
    WriteLe<uint32_t>(Out + 16, static_cast<uint32_t>(63u));
    WriteLe<uint32_t>(Out + 20, static_cast<uint32_t>(kSectorSize));
}

} // namespace

bool IoStorage::TryOpenSyntheticDisk(const wchar_t* NtPath, PHANDLE HostHandleOut, PVOID HostIsb, NTSTATUS& OutStatus) {
    uint32_t DiskIdx = 0;
    if (!ParsePhysicalDiskIndex(NtPath, DiskIdx))
        return false;
    if (DiskIdx != 0u) {
        OutStatus = (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
        if (HostIsb) {
            auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
            Isb->Status = OutStatus;
            Isb->Information = 0;
        }
        return true;
    }
    HANDLE H = (HANDLE)(uintptr_t)gNextDiskHandle.fetch_add(1ULL, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> G(gDiskHandleMu);
        gDiskHandles.insert((uintptr_t)H);
    }
    if (HostHandleOut) *HostHandleOut = H;
    if (HostIsb) {
        auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
        Isb->Status = STATUS_SUCCESS;
        Isb->Information = 1u; // FILE_OPENED
    }
    OutStatus = STATUS_SUCCESS;
    Logger::Log("{GRN}Storage: opened synthetic disk %ls -> handle=%p{RESET}\n", NtPath, H);
    return true;
}

bool IoStorage::IsDiskHandle(HANDLE Handle) {
    if (!Handle || Handle == INVALID_HANDLE_VALUE) return false;
    std::lock_guard<std::mutex> G(gDiskHandleMu);
    return gDiskHandles.count((uintptr_t)Handle) != 0;
}

bool IoStorage::CloseDiskHandle(HANDLE Handle) {
    if (!Handle || Handle == INVALID_HANDLE_VALUE) return false;
    std::lock_guard<std::mutex> G(gDiskHandleMu);
    return gDiskHandles.erase((uintptr_t)Handle) != 0;
}

void IoStorage::ResetHandles() {
    std::lock_guard<std::mutex> G(gDiskHandleMu);
    gDiskHandles.clear();
    gNextDiskHandle.store(0x00000000D15C0001ULL, std::memory_order_relaxed);
}

NTSTATUS IoStorage::DispatchIoctl(
    uc_engine* Uc,
    HANDLE FileHandle,
    ULONG IoControlCode,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    PVOID IoStatusBlock,
    PVOID HostIsb,
    HANDLE Event,
    PVOID ApcRoutine,
    PVOID ApcContext)
{
    std::vector<uint8_t> In(InputBufferLength > 0 ? InputBufferLength : 0);
    if (InputBufferLength > 0 && InputBuffer) {
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)InputBuffer, In.data(), InputBufferLength)) {
            return STATUS_ACCESS_VIOLATION;
        }
    }

    std::vector<uint8_t> Out;
    NTSTATUS St = (NTSTATUS)0xC0000010L; // STATUS_INVALID_DEVICE_REQUEST
    switch (IoControlCode) {
    case 0x002D1400u: // IOCTL_STORAGE_QUERY_PROPERTY
        St = HandleStorageQueryProperty(In, Out);
        break;
    case 0x002D1080u: // IOCTL_STORAGE_GET_DEVICE_NUMBER
        Out.assign(12u, 0);
        WriteLe<uint32_t>(Out.data() + 0, static_cast<uint32_t>(7u)); // FILE_DEVICE_DISK
        St = STATUS_SUCCESS;
        break;
    case 0x00070000u: // IOCTL_DISK_GET_DRIVE_GEOMETRY
        Out.assign(24u, 0);
        BuildDiskGeometry(Out.data());
        St = STATUS_SUCCESS;
        break;
    case 0x000700A0u: // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
        Out.assign(40u, 0);
        BuildDiskGeometry(Out.data());
        WriteLe<uint64_t>(Out.data() + 24, static_cast<uint64_t>(kSyntheticDiskSizeBytes));
        St = STATUS_SUCCESS;
        break;
    case 0x0007405Cu: // IOCTL_DISK_GET_LENGTH_INFO
        Out.assign(8u, 0);
        WriteLe<uint64_t>(Out.data() + 0, static_cast<uint64_t>(kSyntheticDiskSizeBytes));
        St = STATUS_SUCCESS;
        break;
    case 0x00070050u: { // IOCTL_DISK_GET_DRIVE_LAYOUT_EX (GPT)
        const uint32_t Total = 48u + 144u;
        Out.assign(Total, 0);
        WriteLe<uint32_t>(Out.data() + 0, static_cast<uint32_t>(1u)); // PARTITION_STYLE_GPT
        WriteLe<uint32_t>(Out.data() + 4, static_cast<uint32_t>(1u)); // PartitionCount
        const uint8_t DiskGuid[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x48, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 };
        memcpy(Out.data() + 8, DiskGuid, 16);
        WriteLe<uint64_t>(Out.data() + 24, static_cast<uint64_t>(0x4400ULL));
        WriteLe<uint64_t>(Out.data() + 32, static_cast<uint64_t>(kSyntheticDiskSizeBytes - 0x8800ULL));
        WriteLe<uint32_t>(Out.data() + 40, static_cast<uint32_t>(128u));
        WriteLe<uint32_t>(Out.data() + 48, static_cast<uint32_t>(1u)); // GPT partition entry
        WriteLe<uint64_t>(Out.data() + 56, static_cast<uint64_t>(0x100000ULL));
        WriteLe<uint64_t>(Out.data() + 64, static_cast<uint64_t>(kSyntheticDiskSizeBytes - 0x200000ULL));
        WriteLe<uint32_t>(Out.data() + 72, static_cast<uint32_t>(1u));
        St = STATUS_SUCCESS;
        break;
    }
    case 0x00074080u: // SMART_GET_VERSION
        Out.assign(24u, 0);
        Out[0] = 1u; // bVersion
        Out[1] = 1u; // bRevision
        Out[3] = 1u; // bIDEDeviceMap
        WriteLe<uint32_t>(Out.data() + 4, static_cast<uint32_t>(7u)); // fCapabilities
        St = STATUS_SUCCESS;
        break;
    case 0x0007C088u: // SMART_RCV_DRIVE_DATA
        Out.assign(16u + 512u, 0);
        WriteLe<uint32_t>(Out.data() + 0, static_cast<uint32_t>(512u)); // cBufferSize
        BuildAtaIdentify512(Out.data() + 16u);
        St = STATUS_SUCCESS;
        break;
    case 0x0004D02Cu: { // IOCTL_ATA_PASS_THROUGH (x64 ATA_PASS_THROUGH_EX = 48 bytes)
        if (In.size() >= 48u) {
            uint32_t DataXferLen = 0;
            uint64_t DataOff = 0;
            memcpy(&DataXferLen, In.data() + 0x08, 4);
            memcpy(&DataOff, In.data() + 0x18, 8);
            const size_t TargetSz = (std::max)((size_t)OutputBufferLength, (size_t)In.size());
            if (TargetSz >= 512u && (DataXferLen == 0u || DataXferLen >= 512u)) {
                Out.assign(TargetSz, 0);
                memcpy(Out.data(), In.data(), (std::min)(In.size(), Out.size()));
                const size_t WriteOff = (DataOff + 512u <= Out.size()) ? (size_t)DataOff : 0u;
                BuildAtaIdentify512(Out.data() + WriteOff);
                St = STATUS_SUCCESS;
            }
        }
        break;
    }
    case 0x0004D008u: { // IOCTL_SCSI_MINIPORT
        if (In.size() >= 28u) {
            Out = In;
            if (Out.size() >= 28u + 512u) {
                BuildAtaIdentify512(Out.data() + Out.size() - 512u);
                St = STATUS_SUCCESS;
            }
        }
        break;
    }
    default:
        break;
    }

    ULONG_PTR Info = 0;
    if (St == STATUS_SUCCESS && !Out.empty()) {
        ULONG CopyLen = (ULONG)(std::min)((size_t)OutputBufferLength, Out.size());
        if (CopyLen > 0 && OutputBuffer) {
            if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutputBuffer, Out.data(), CopyLen)) {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        Info = CopyLen;
        if (OutputBufferLength < Out.size()) {
            if (IoControlCode == 0x002D1400u && OutputBufferLength >= 8u) {
                St = STATUS_SUCCESS; // STORAGE_DESCRIPTOR_HEADER size probe
            } else {
                St = (NTSTATUS)0x80000005L; // STATUS_BUFFER_OVERFLOW
            }
        }
    }
    WriteIosb(IoStatusBlock, HostIsb, Uc, St, Info);
    IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock);
    Logger::Log("{CYN}StorageIoctl(handle=%p) code=0x%08x in=%u out=%u -> 0x%08x info=%llu{RESET}\n",
        FileHandle, IoControlCode, InputBufferLength, OutputBufferLength, (uint32_t)St, (unsigned long long)Info);
    return St;
}
