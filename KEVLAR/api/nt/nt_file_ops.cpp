#include "include/unaligned_io.h"
#include "nt_file.h"
#include "core/io/io_manager.h"
#include "core/registry/virtual_fs.h"
#include "api/io/io_device.h"
#include "api/io/io_storage_ioctl.h"
#include "api/ob/ob_directory.h"
#include "api/nt/nt_memory.h"
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {
std::mutex g_CatRootDirMu;
std::unordered_map<HANDLE, uint32_t> g_CatRootDirCounts;

bool IsCatRootDirPath(const wchar_t* PathStr) {
    if (!PathStr) return false;
    std::wstring Low(PathStr);
    for (wchar_t& C : Low) {
        if (C >= L'A' && C <= L'Z') C = (wchar_t)(C - L'A' + L'a');
    }
    if (Low.find(L"\\catroot\\") == std::wstring::npos && Low.find(L"\\catroot") == std::wstring::npos)
        return false;
    if (Low.size() >= 4 && Low.compare(Low.size() - 4, 4, L".cat") == 0)
        return false;
    return true;
}

bool IsFilteredVmCatalogName(const wchar_t* Name, ULONG ByteLen) {
    size_t Chars = ByteLen / sizeof(wchar_t);
    if (Chars == 0 || !Name) return false;
    std::wstring Low;
    Low.reserve(Chars);
    for (size_t I = 0; I < Chars; ++I) {
        wchar_t C = Name[I];
        if (C >= L'A' && C <= L'Z') C = (wchar_t)(C - L'A' + L'a');
        Low.push_back(C);
    }
    static const wchar_t* const kVmPrefixes[] = { L"vm", L"vbox", L"vsock", L"oem", L"prl_", L"qemu" };
    for (const wchar_t* Pfx : kVmPrefixes) {
        size_t PfxLen = wcslen(Pfx);
        if (Low.size() >= PfxLen && Low.compare(0, PfxLen, Pfx) == 0)
            return true;
    }
    return false;
}

NTSTATUS DispatchControlFileInternal(
    HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock,
    ULONG ControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength,
    UCHAR MajorFunction)
{
    auto* HostIsb = IoStatusBlock ? (_IO_STATUS_BLOCK*)UcPtr(IoStatusBlock) : nullptr;
    auto HostInBuf = InputBuffer ? UcPtr(InputBuffer) : nullptr;
    auto HostOutBuf = OutputBuffer ? UcPtr(OutputBuffer) : nullptr;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    uint64_t DevUc = 0, FileObjUc = 0;
    ACCESS_MASK GrantedAccess = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FileObjUc, &GrantedAccess)) {
        const ULONG IoctlReqAccess = (ControlCode >> 14) & 0x3u;
        if (IoctlReqAccess != 0) {
            bool HasRead = (GrantedAccess & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA)) != 0;
            bool HasWrite = (GrantedAccess & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
            if (const auto* HostFo = FileObjUc ? (const _FILE_OBJECT*)UnicornMem::UcToHost(FileObjUc) : nullptr) {
                HasRead = HostFo->ReadAccess != 0;
                HasWrite = HostFo->WriteAccess != 0;
            }
            if (((IoctlReqAccess & 0x1u) && !HasRead) || ((IoctlReqAccess & 0x2u) && !HasWrite)) {
                return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
            }
        }
        std::vector<uint8_t> InTmp(InputBufferLength > 0 ? InputBufferLength : 1u, 0);
        if (InputBufferLength > 0) {
            if (!InputBuffer)
                return (NTSTATUS)0xC000000DL;
            if (Uc && uc_mem_read(Uc, (uint64_t)InputBuffer, InTmp.data(), InputBufferLength) == UC_ERR_OK) {
            } else if (HostInBuf) {
                memcpy(InTmp.data(), HostInBuf, InputBufferLength);
            }
        }
        if (OutputBufferLength > 0 && !OutputBuffer)
            return (NTSTATUS)0xC000000DL;
        IoManager::ResetCallerIoEvent(Event);

        IoManager::AsyncGuestIoParams AsyncParams{};
        AsyncParams.AllowPendingReturn = !NtFileIsGuestDeviceFileObjectSync(FileObjUc);
        AsyncParams.OriginatingThreadUc = UnicornThread::GetCurrentEthreadUc();
        AsyncParams.CallerOutputGuestVa = (uint64_t)OutputBuffer;
        AsyncParams.CallerOutputLength = OutputBufferLength;
        AsyncParams.CallerIosbGuestVa = (uint64_t)IoStatusBlock;
        AsyncParams.CallerEvent = Event;
        AsyncParams.ApcRoutineUc = (uint64_t)ApcRoutine;
        AsyncParams.ApcContextUc = (uint64_t)ApcContext;
        AsyncParams.MajorFunction = MajorFunction;

        std::vector<uint8_t> OutTmp(OutputBufferLength > 0 ? OutputBufferLength : 1u, 0);
        ULONG BytesRet = 0;
        auto Res = IoManager::DispatchDeviceIoControl(
            DevUc, FileObjUc, ControlCode,
            InputBufferLength > 0 ? InTmp.data() : nullptr, InputBufferLength,
            OutputBufferLength > 0 ? OutTmp.data() : nullptr, OutputBufferLength,
            &BytesRet, &AsyncParams);
        if (Res.PendingDetached)
            return (NTSTATUS)0x00000103L;
        ULONG CopyLen = (BytesRet < OutputBufferLength) ? BytesRet : OutputBufferLength;
        if (CopyLen > 0 && OutputBuffer && ((((uint32_t)Res.Status) >> 30) != 3u)) {
            if (Uc) uc_mem_write(Uc, (uint64_t)OutputBuffer, OutTmp.data(), CopyLen);
            else if (HostOutBuf) memcpy(HostOutBuf, OutTmp.data(), CopyLen);
        }
        NtFileWriteCallerIoStatusBlock(IoStatusBlock, HostIsb, Uc, Res.Status, Res.Information);
        IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock, AsyncParams.OriginatingThreadUc);
        Logger::Log("{GRN}\tDispatchControlFile(mj=0x%02x dev=0x%llx) code=0x%08x -> 0x%08x info=%llu{RESET}\n",
            (unsigned)MajorFunction, DevUc, ControlCode, (uint32_t)Res.Status, (uint64_t)Res.Information);
        return Res.Status;
    }

    if (IoStorage::IsDiskHandle(FileHandle)) {
        return IoStorage::DispatchIoctl(Uc, FileHandle, ControlCode, InputBuffer, InputBufferLength,
            OutputBuffer, OutputBufferLength, IoStatusBlock, HostIsb, Event, ApcRoutine, ApcContext);
    }
    if (HostIsb) { HostIsb->Status = (NTSTATUS)0xC0000010L; HostIsb->Information = 0; }
    return (NTSTATUS)0xC0000010L; // STATUS_INVALID_DEVICE_REQUEST
}
} // namespace

void NtFileTrackCatRootDirHandle(HANDLE Handle, const wchar_t* PathStr) {
    if (!Handle || !IsCatRootDirPath(PathStr)) return;
    std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
    g_CatRootDirCounts[Handle] = 0;
}

void NtFileUntrackCatRootDirHandle(HANDLE Handle) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
    g_CatRootDirCounts.erase(Handle);
}

void NtFileResetCatRootState() {
    std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
    g_CatRootDirCounts.clear();
}

NTSTATUS h_ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    auto HostHandle = UcPtr(SectionHandle);
    if (!HostHandle)
        return (NTSTATUS)0xC000000DL;
    std::wstring ResolvedPath;
    NTSTATUS PathSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, ResolvedPath, nullptr);
    if (PathSt < 0) return PathSt;
    const wchar_t* NameStr = ResolvedPath.empty() ? nullptr : ResolvedPath.c_str();
    HANDLE OutH = nullptr;
    NTSTATUS Ret = SectionHandleManager::OpenNamedSection(NameStr, DesiredAccess, OutH);
    if (Ret >= 0) {
        *HostHandle = OutH;
    }
    Logger::Log("{CYN}\tZwOpenSection: name=%ls access=0x%08x -> ret=0x%08x handle=%p{RESET}\n",
        NameStr ? NameStr : L"(null)", (uint32_t)DesiredAccess, (uint32_t)Ret, OutH);
    return Ret;
}

NTSTATUS h_ZwDeviceIoControlFile(
    HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)
{
    return DispatchControlFileInternal(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
        IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, 0x0Eu);
}

NTSTATUS h_ZwFsControlFile(
    HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock,
    ULONG FsControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength)
{
    return DispatchControlFileInternal(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
        FsControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, 0x0Du);
}

NTSTATUS h_NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
    PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, uint32_t FileInformationClass,
    BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan) {
    (void)Event;
    (void)ApcRoutine;
    (void)ApcContext;
    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);

    auto HostIsb = UcPtr(IoStatusBlock);
    auto HostInfo = UcPtr(FileInformation);
    PUNICODE_STRING HostFileName = nullptr;
    UNICODE_STRING LocalFileName = {};

    if (FileName) {
        auto UcFileName = UcPtr(FileName);
        if (UcFileName && UcFileName->Buffer) {
            LocalFileName.Buffer = UcPtr(UcFileName->Buffer);
            LocalFileName.Length = UcFileName->Length;
            LocalFileName.MaximumLength = UcFileName->MaximumLength;
            HostFileName = &LocalFileName;
        }
    }

    Logger::Log("  {GRY}NtQueryDirectoryFile: handle=%p class=%u len=%u{RESET}\n",
        FileHandle, FileInformationClass, Length);

    bool IsCatRoot = false;
    uint32_t SeenBatches = 0;
    {
        std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
        auto It = g_CatRootDirCounts.find(FileHandle);
        if (It != g_CatRootDirCounts.end()) {
            IsCatRoot = true;
            if (RestartScan)
                It->second = 0;
            SeenBatches = It->second;
        }
    }

    constexpr uint32_t kMaxCatRootFiles = 16;
    if (IsCatRoot && SeenBatches >= (ReturnSingleEntry ? (kMaxCatRootFiles + 2) : 1)) {
        if (HostIsb) {
            auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
            Isb->Status = (NTSTATUS)0x80000006;
            Isb->Information = 0;
        }
        return (NTSTATUS)0x80000006; // STATUS_NO_MORE_FILES
    }

    auto Ret = __NtRoutine("NtQueryDirectoryFile", FileHandle, (HANDLE)NULL, (PVOID)NULL, (PVOID)NULL,
        HostIsb, HostInfo, Length, FileInformationClass, ReturnSingleEntry, HostFileName, RestartScan);

    if (IsCatRoot && Ret == 0 && HostInfo) {
        size_t NameLenOff = 0x3C;
        size_t NameOff = 0;
        if (FileInformationClass == 1) NameOff = 0x40;
        else if (FileInformationClass == 2) NameOff = 0x44;
        else if (FileInformationClass == 3) NameOff = 0x5E;
        else if (FileInformationClass == 37) NameOff = 0x68;

        if (NameOff != 0 && Length > NameOff) {
            const uint8_t* Base = (const uint8_t*)HostInfo;
            uint32_t TotalAvail = Length;
            if (HostIsb) {
                ULONG_PTR InfoLen = ((_IO_STATUS_BLOCK*)HostIsb)->Information;
                if (InfoLen > 0 && InfoLen <= Length)
                    TotalAvail = (uint32_t)InfoLen;
            }
            std::vector<uint8_t> Compact;
            Compact.reserve(TotalAvail);
            uint32_t KeptTotal = 0;
            uint32_t KeptCats = 0;
            uint32_t PrevKeptOff = 0;
            bool HasPrev = false;

            uint32_t CurOff = 0;
            while (CurOff + NameOff <= TotalAvail) {
                const uint8_t* Ent = Base + CurOff;
                uint32_t NextOff = ReadLe<uint32_t>(Ent + 0x00);
                uint32_t FnLen = ReadLe<uint32_t>(Ent + NameLenOff);
                if (CurOff + NameOff + FnLen > TotalAvail)
                    break;
                uint32_t EntSize = (NextOff != 0 && CurOff + NextOff <= TotalAvail)
                    ? NextOff
                    : ((uint32_t)(NameOff + FnLen + 7u) & ~7u);
                if (CurOff + EntSize > TotalAvail)
                    EntSize = TotalAvail - CurOff;

                const wchar_t* FnPtr = (const wchar_t*)(Ent + NameOff);
                bool IsDot = ((FnLen == 2 && FnPtr[0] == L'.') || (FnLen == 4 && FnPtr[0] == L'.' && FnPtr[1] == L'.'));
                bool Keep = IsDot || (!IsFilteredVmCatalogName(FnPtr, FnLen) && KeptCats < kMaxCatRootFiles);
                if (Keep && Compact.size() + EntSize <= Length) {
                    uint32_t OutOff = (uint32_t)Compact.size();
                    Compact.insert(Compact.end(), Ent, Ent + EntSize);
                    WriteLe<uint32_t>(Compact.data() + OutOff, static_cast<uint32_t>(0));
                    if (HasPrev) {
                        WriteLe<uint32_t>(Compact.data() + PrevKeptOff, static_cast<uint32_t>(OutOff - PrevKeptOff));
                    }
                    PrevKeptOff = OutOff;
                    HasPrev = true;
                    KeptTotal++;
                    if (!IsDot) KeptCats++;
                }

                if (NextOff == 0 || (KeptCats >= kMaxCatRootFiles && !ReturnSingleEntry))
                    break;
                CurOff += NextOff;
            }

            if (KeptTotal > 0) {
                memcpy(HostInfo, Compact.data(), Compact.size());
                if (HostIsb) {
                    auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
                    Isb->Status = 0;
                    Isb->Information = Compact.size();
                }
                std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
                g_CatRootDirCounts[FileHandle] = ReturnSingleEntry ? (SeenBatches + 1) : 1;
                Logger::Log("  {GRN}CatRoot bounded dir: kept %u entries (%u cats), %zu B{RESET}\n",
                    KeptTotal, KeptCats, Compact.size());
            } else {
                if (HostIsb) {
                    auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
                    Isb->Status = (NTSTATUS)0x80000006;
                    Isb->Information = 0;
                }
                std::lock_guard<std::mutex> Lk(g_CatRootDirMu);
                g_CatRootDirCounts[FileHandle] = kMaxCatRootFiles + 2;
                return (NTSTATUS)0x80000006;
            }
        }
    }
    return Ret;
}
