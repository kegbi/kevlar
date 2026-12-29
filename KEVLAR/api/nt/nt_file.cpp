#include "nt_file.h"
#include "nt_reg_notify.h"
#include "core/io/io_manager.h"
#include "core/registry/virtual_fs.h"
#include "core/object/handle_manager.h"
#include "nt_memory.h"
#include "api/ps/ps_process.h"
#include "api/ps/se_security_ops.h"
#include "api/io/io_device.h"
#include "api/io/io_storage_ioctl.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_event.h"
#include "api/ob/cm_callback.h"
#include "api/ob/ob_directory.h"
#include "api/ob/ob_object.h"
#include "host/config/kevlar_telemetry.h"
#include <vector>

bool NtFileIsGuestDeviceFileObjectSync(uint64_t FileObjUc) {
    if (const auto* HostFo = FileObjUc ? (const _FILE_OBJECT*)UnicornMem::UcToHost(FileObjUc) : nullptr) {
        return (HostFo->Flags & 0x00000002u /*FO_SYNCHRONOUS_IO*/) != 0u;
    }
    return false;
}

void NtFileWriteCallerIoStatusBlock(PVOID IoStatusBlock, _IO_STATUS_BLOCK* HostIsb, uc_engine* Uc, NTSTATUS Status, ULONG_PTR Info) {
    if (HostIsb) {
        HostIsb->Status = Status;
        HostIsb->Information = Info;
    } else if (IoStatusBlock && Uc) {
        _IO_STATUS_BLOCK LocalIsb{};
        LocalIsb.Status = Status;
        LocalIsb.Information = Info;
        uc_mem_write(Uc, (uint64_t)IoStatusBlock, &LocalIsb, sizeof(LocalIsb));
    }
}

namespace {
bool ResolveGuestDeviceByteOffset(
    uint64_t FileObjUc,
    const LARGE_INTEGER* HostOffset,
    bool IsWrite,
    LONGLONG& OutEffectiveOffset,
    bool& OutUsesFilePointer)
{
    OutEffectiveOffset = 0;
    OutUsesFilePointer = false;
    int64_t CurPos = 0;
    if (const auto* HostFo = FileObjUc ? (const _FILE_OBJECT*)UnicornMem::UcToHost(FileObjUc) : nullptr) {
        CurPos = HostFo->CurrentByteOffset.QuadPart;
    }
    if (!HostOffset ||
        (HostOffset->HighPart == -1L && HostOffset->LowPart == 0xFFFFFFFEu /*FILE_USE_FILE_POINTER_POSITION*/)) {
        OutEffectiveOffset = CurPos;
        OutUsesFilePointer = true;
        return true;
    }
    if (IsWrite && HostOffset->HighPart == -1L && HostOffset->LowPart == 0xFFFFFFFFu /*FILE_WRITE_TO_END_OF_FILE*/) {
        OutEffectiveOffset = -1LL;
        return true;
    }
    if (HostOffset->QuadPart < 0) {
        return false;
    }
    OutEffectiveOffset = HostOffset->QuadPart;
    return true;
}

void UpdateGuestDeviceFileOffset(uint64_t FileObjUc, LONGLONG BaseOffset, ULONG_PTR BytesTransferred, NTSTATUS Status) {
    if ((((uint32_t)Status) >> 30) == 3u || !FileObjUc || BaseOffset < 0)
        return;
    if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUc)) {
        HostFo->CurrentByteOffset.QuadPart = BaseOffset + (LONGLONG)BytesTransferred;
    }
}

bool TryOpenPreservedDriverReadOnly(const wchar_t* PathStr, ACCESS_MASK DesiredAccess, ULONG CreateDisposition, HANDLE& OutHandle) {
    OutHandle = INVALID_HANDLE_VALUE;
    if (!PathStr || !PathStr[0])
        return false;
    if ((DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0)
        return false;
    if (CreateDisposition != 1 && CreateDisposition != 3)
        return false;
    const std::string DrvPath = KevlarTelemetry::GetDriverPathSnapshot();
    if (DrvPath.empty())
        return false;

    int WideLen = MultiByteToWideChar(CP_UTF8, 0, DrvPath.c_str(), -1, nullptr, 0);
    if (WideLen <= 1) {
        WideLen = MultiByteToWideChar(CP_ACP, 0, DrvPath.c_str(), -1, nullptr, 0);
        if (WideLen <= 1) return false;
    }
    std::wstring WideDrvPath(WideLen - 1, L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, DrvPath.c_str(), -1, &WideDrvPath[0], WideLen) <= 0) {
        if (MultiByteToWideChar(CP_ACP, 0, DrvPath.c_str(), -1, &WideDrvPath[0], WideLen) <= 0)
            return false;
    }

    size_t Slash = WideDrvPath.find_last_of(L"\\/");
    std::wstring BaseName = (Slash != std::wstring::npos) ? WideDrvPath.substr(Slash + 1) : WideDrvPath;
    if (BaseName.empty())
        return false;

    std::wstring ReqPath(PathStr);
    if (ReqPath.size() <= BaseName.size())
        return false;
    wchar_t Sep = ReqPath[ReqPath.size() - BaseName.size() - 1];
    if (Sep != L'\\' && Sep != L'/')
        return false;
    if (_wcsicmp(ReqPath.c_str() + (ReqPath.size() - BaseName.size()), BaseName.c_str()) != 0)
        return false;

    HANDLE H = CreateFileW(
        WideDrvPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (H == INVALID_HANDLE_VALUE)
        return false;
    OutHandle = H;
    return true;
}
}

NTSTATUS h_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength) {
    auto HostHandle = UcPtr(FileHandle);
    auto HostIsb = UcPtr(IoStatusBlock);
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    std::wstring RootedPath;
    NTSTATUS RootSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, RootedPath, nullptr);
    if (RootSt < 0) return RootSt;
    if (!RootedPath.empty()) {
        LocalName.Buffer = (PWSTR)RootedPath.c_str();
        LocalName.Length = (USHORT)(RootedPath.size() * sizeof(wchar_t));
        LocalName.MaximumLength = (USHORT)(LocalName.Length + sizeof(wchar_t));
        LocalOa.ObjectName = &LocalName;
    }

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;
    Logger::Log("  {YEL}ZwCreateFile: {WHT}%ls{RESET}\n", PathStr ? PathStr : L"(null)");
    if (!HostHandle)
        return (NTSTATUS)0xC000000DL;

    if (PathStr && DeviceTracker::FindByName(PathStr) != 0) {
        HANDLE DevH = nullptr;
        NTSTATUS DevSt = DeviceTracker::OpenGuestDeviceHandle(PathStr, DevH, DesiredAccess, CreateOptions);
        if (DevSt >= 0) *HostHandle = DevH;
        if (HostIsb) { auto* Isb = (_IO_STATUS_BLOCK*)HostIsb; Isb->Status = DevSt; Isb->Information = (DevSt >= 0) ? 1 : 0; }
        return DevSt;
    }
    NTSTATUS DiskSt = 0;
    if (IoStorage::TryOpenSyntheticDisk(PathStr, HostHandle, HostIsb, DiskSt)) return DiskSt;

    bool VfsRejected = false;
    std::wstring LocalPath = PathStr ? VirtualFs::NtPathToLocalW(PathStr, &VfsRejected) : L"";
    if (VfsRejected) {
        return (NTSTATUS)0xC0000039L; // STATUS_OBJECT_PATH_INVALID
    }

    if (!LocalPath.empty()) {
        bool IsCreate = (CreateDisposition == 0 || CreateDisposition == 2 || CreateDisposition == 3 || CreateDisposition == 5);
        bool WantsWrite = (DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
        bool Exists = VirtualFs::LocalExists(LocalPath);

        if (IsCreate || Exists) {
            HANDLE H = VirtualFs::CreateLocalFile(LocalPath, DesiredAccess, FileAttributes, ShareAccess, CreateDisposition, CreateOptions);
            if (H != INVALID_HANDLE_VALUE) {
                HandleManager::RegisterOwnedHostHandle(H);
                *HostHandle = H;
                if (HostIsb) {
                    auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                    Isb->Status = 0;
                    if (!Exists)
                        Isb->Information = 2; // FILE_CREATED
                    else if (CreateDisposition == 0)
                        Isb->Information = 0; // FILE_SUPERSEDED
                    else if (CreateDisposition == 4 || CreateDisposition == 5)
                        Isb->Information = 3; // FILE_OVERWRITTEN
                    else
                        Isb->Information = 1; // FILE_OPENED
                }
                Logger::Log("  {GRN}VFS: created/opened {WHT}%ls {GRN}-> handle {WHT}%p{RESET}\n", LocalPath.c_str(), H);
                return 0;
            }
            DWORD Err = GetLastError();
            Logger::Log("  {YEL}VFS: CreateFile failed for %ls (err=%lu){RESET}\n", LocalPath.c_str(), Err);
            if (Err == ERROR_FILE_EXISTS || Err == ERROR_ALREADY_EXISTS)
                return (NTSTATUS)0xC0000035; // STATUS_OBJECT_NAME_COLLISION
            if (Err == ERROR_PATH_NOT_FOUND)
                return (NTSTATUS)0xC000003A; // STATUS_OBJECT_PATH_NOT_FOUND
            if (Err == ERROR_ACCESS_DENIED)
                return (NTSTATUS)0xC0000022; // STATUS_ACCESS_DENIED
            if (Err == ERROR_FILE_NOT_FOUND)
                return (NTSTATUS)0xC0000034; // STATUS_OBJECT_NAME_NOT_FOUND
            return (NTSTATUS)0xC0000001; // STATUS_UNSUCCESSFUL
        }

        if (WantsWrite || CreateDisposition == 4) {
            return (NTSTATUS)0xC0000034; // Do not fall back to mutating host filesystem
        }

        if (CreateDisposition == 1) {
            std::wstring RewrittenStorage;
            UNICODE_STRING RewrittenName = {};
            RewriteSystemRootPath(LocalOa, RewrittenName, RewrittenStorage);
            ULONG SafeOptions = CreateOptions & ~(0x00010000);
            ACCESS_MASK SafeAccess = DesiredAccess;
            if (SafeOptions & (0x10 | 0x20))
                SafeAccess |= SYNCHRONIZE;
            LARGE_INTEGER LocalAllocSize = {};
            PLARGE_INTEGER HostAllocSize = nullptr;
            if (AllocationSize && UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)AllocationSize, &LocalAllocSize, sizeof(LocalAllocSize))) {
                HostAllocSize = &LocalAllocSize;
            }
            (void)EaBuffer; (void)EaLength;
            auto Ret = __NtRoutine("NtCreateFile", HostHandle, SafeAccess, &LocalOa, HostIsb, HostAllocSize, FileAttributes, ShareAccess,
                CreateDisposition, SafeOptions, (PVOID)nullptr, (ULONG)0);
            if (Ret == (NTSTATUS)0xC0000034) {
                OBJECT_ATTRIBUTES AliasOa = LocalOa;
                UNICODE_STRING AliasName = LocalName;
                std::wstring AliasStorage;
                if (RewriteDumpMiniportAlias(AliasOa, AliasName, AliasStorage)) {
                    Ret = __NtRoutine("NtCreateFile", HostHandle, SafeAccess, &AliasOa, HostIsb, HostAllocSize, FileAttributes, ShareAccess,
                        CreateDisposition, SafeOptions, (PVOID)nullptr, (ULONG)0);
                    Logger::Log("  {GRN}OS alias NtCreateFile %ls -> %08x{RESET}\n", AliasStorage.c_str(), Ret);
                }
            }
            if (Ret >= 0 && HostHandle && *HostHandle) {
                HandleManager::RegisterOwnedHostHandle(*HostHandle);
            }
            if (Ret == (NTSTATUS)0xC0000034 && HostHandle) {
                HANDLE SelfH = INVALID_HANDLE_VALUE;
                if (TryOpenPreservedDriverReadOnly(PathStr, DesiredAccess, CreateDisposition, SelfH)) {
                    HandleManager::RegisterOwnedHostHandle(SelfH);
                    *HostHandle = SelfH;
                    if (HostIsb) {
                        auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                        Isb->Status = 0;
                        Isb->Information = 1;
                    }
                    Logger::Log("  {GRN}Preserved driver self-open: %ls -> handle %p{RESET}\n", PathStr ? PathStr : L"(null)", SelfH);
                    return 0;
                }
            }
            Logger::Log("  {GRY}OS fallback return: {WHT}%08x{RESET}\n", Ret);
            if (Ret >= 0 && HostHandle && *HostHandle) {
                NtFileTrackCatRootDirHandle(*HostHandle, PathStr);
            }
            return Ret;
        }
    }

    // Hermetic guard: never allow non-read-only or create/overwrite/delete-on-close fallthrough to host OS
    if ((DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER)) != 0 ||
        CreateDisposition != 1 || (CreateOptions & 0x00001000) != 0) {
        return (NTSTATUS)0xC0000034;
    }

    std::wstring RewrittenStorage;
    UNICODE_STRING RewrittenName = {};
    RewriteSystemRootPath(LocalOa, RewrittenName, RewrittenStorage);
    ULONG SafeOptions = CreateOptions & ~(0x00010000);
    ACCESS_MASK SafeAccess = DesiredAccess;
    if (SafeOptions & (0x10 | 0x20))
        SafeAccess |= SYNCHRONIZE;
    LARGE_INTEGER LocalAllocSize = {};
    PLARGE_INTEGER HostAllocSize = nullptr;
    if (AllocationSize && UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)AllocationSize, &LocalAllocSize, sizeof(LocalAllocSize))) {
        HostAllocSize = &LocalAllocSize;
    }
    (void)EaBuffer; (void)EaLength;
    auto Ret = __NtRoutine("NtCreateFile", HostHandle, SafeAccess, &LocalOa, HostIsb, HostAllocSize, FileAttributes, ShareAccess,
        CreateDisposition, SafeOptions, (PVOID)nullptr, (ULONG)0);
    if (Ret == (NTSTATUS)0xC0000034) {
        OBJECT_ATTRIBUTES AliasOa = LocalOa;
        UNICODE_STRING AliasName = LocalName;
        std::wstring AliasStorage;
        if (RewriteDumpMiniportAlias(AliasOa, AliasName, AliasStorage)) {
            Ret = __NtRoutine("NtCreateFile", HostHandle, SafeAccess, &AliasOa, HostIsb, HostAllocSize, FileAttributes, ShareAccess,
                CreateDisposition, SafeOptions, (PVOID)nullptr, (ULONG)0);
            Logger::Log("  {GRN}Alias NtCreateFile %ls -> %08x{RESET}\n", AliasStorage.c_str(), Ret);
        }
    }
    if (Ret >= 0 && HostHandle && *HostHandle) {
        HandleManager::RegisterOwnedHostHandle(*HostHandle);
    }
    if (Ret == (NTSTATUS)0xC0000034 && HostHandle) {
        HANDLE SelfH = INVALID_HANDLE_VALUE;
        if (TryOpenPreservedDriverReadOnly(PathStr, DesiredAccess, CreateDisposition, SelfH)) {
            HandleManager::RegisterOwnedHostHandle(SelfH);
            *HostHandle = SelfH;
            if (HostIsb) {
                auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                Isb->Status = 0;
                Isb->Information = 1;
            }
            Logger::Log("  {GRN}Preserved driver self-open: %ls -> handle %p{RESET}\n", PathStr ? PathStr : L"(null)", SelfH);
            return 0;
        }
    }
    Logger::Log("  {GRY}Return: {WHT}%08x{RESET}\n", Ret);
    if (Ret >= 0 && HostHandle && *HostHandle) {
        NtFileTrackCatRootDirHandle(*HostHandle, PathStr);
    }
    return Ret;
}

NTSTATUS h_NtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);
    auto* HostIsb = IoStatusBlock ? (_IO_STATUS_BLOCK*)UcPtr(IoStatusBlock) : nullptr;
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostOffset = ByteOffset ? UcPtr(ByteOffset) : nullptr;
    auto HostKey = Key ? UcPtr(Key) : nullptr;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    uint64_t DevUc = 0, FileObjUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FileObjUc)) {
        if (Length > 0 && !Buffer)
            return (NTSTATUS)0xC000000DL;
        LONGLONG EffectiveOffset = 0;
        bool UsesFilePtr = false;
        if (!ResolveGuestDeviceByteOffset(FileObjUc, HostOffset, false, EffectiveOffset, UsesFilePtr))
            return (NTSTATUS)0xC000000DL;
        (void)UsesFilePtr;
        IoManager::ResetCallerIoEvent(Event);

        IoManager::AsyncGuestIoParams AsyncParams{};
        AsyncParams.AllowPendingReturn = !NtFileIsGuestDeviceFileObjectSync(FileObjUc);
        AsyncParams.OriginatingThreadUc = UnicornThread::GetCurrentEthreadUc();
        AsyncParams.CallerOutputGuestVa = (uint64_t)Buffer;
        AsyncParams.CallerOutputLength = Length;
        AsyncParams.CallerIosbGuestVa = (uint64_t)IoStatusBlock;
        AsyncParams.CallerEvent = Event;
        AsyncParams.ApcRoutineUc = (uint64_t)ApcRoutine;
        AsyncParams.ApcContextUc = (uint64_t)ApcContext;
        AsyncParams.BaseByteOffset = EffectiveOffset;
        AsyncParams.UpdateFileOffsetOnComplete = true;

        std::vector<uint8_t> Tmp(Length > 0 ? Length : 1u, 0);
        ULONG BytesRead = 0;
        const ULONG KeyVal = HostKey ? *HostKey : 0u;
        auto Res = IoManager::DispatchRead(
            DevUc, FileObjUc, Length > 0 ? Tmp.data() : nullptr, Length, EffectiveOffset, &BytesRead, KeyVal, &AsyncParams);
        if (Res.PendingDetached) {
            return (NTSTATUS)0x00000103L; // STATUS_PENDING
        }
        ULONG CopyBytes = (BytesRead < Length) ? BytesRead : Length;
        if (CopyBytes > 0 && Buffer && ((((uint32_t)Res.Status) >> 30) != 3u)) {
            if (Uc) uc_mem_write(Uc, (uint64_t)Buffer, Tmp.data(), CopyBytes);
            else if (HostBuf) memcpy(HostBuf, Tmp.data(), CopyBytes);
        }
        UpdateGuestDeviceFileOffset(FileObjUc, EffectiveOffset, Res.Information, Res.Status);
        NtFileWriteCallerIoStatusBlock(IoStatusBlock, HostIsb, Uc, Res.Status, Res.Information);
        IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock, AsyncParams.OriginatingThreadUc);
        return Res.Status;
    }

    IoManager::ResetCallerIoEvent(Event);
    std::vector<uint8_t> BounceBuf(Length > 0 ? Length : 1u, 0);
    _IO_STATUS_BLOCK LocalIsb = {};
    auto Ret = __NtRoutine("NtReadFile", FileHandle, (HANDLE)NULL, (PVOID)NULL, (PVOID)NULL,
        HostIsb ? &LocalIsb : nullptr, Length > 0 ? BounceBuf.data() : nullptr, Length, HostOffset, HostKey);
    if (HostIsb) *HostIsb = LocalIsb;
    if (Length > 0 && Buffer && ((((uint32_t)Ret) >> 30) != 3u)) {
        size_t CopyLen = (LocalIsb.Information > 0 && LocalIsb.Information <= Length) ? (size_t)LocalIsb.Information : (size_t)Length;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, BounceBuf.data(), CopyLen);
    }
    if ((((uint32_t)Ret) >> 30) != 3u) {
        IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock);
    }
    Logger::Log("{CYN}\tNtReadFile: handle=%p len=%u ret=%08x{RESET}\n", FileHandle, Length, Ret);
    return Ret;
}

static bool IsHandleInsideVfsRoot(HANDLE FileHandle) {
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE)
        return false;
    std::wstring VfsRoot = VirtualFs::GetVfsRoot();
    if (VfsRoot.empty())
        return false;
    wchar_t FinalBuf[1024] = {};
    DWORD Len = GetFinalPathNameByHandleW(FileHandle, FinalBuf, 1020, FILE_NAME_NORMALIZED);
    if (Len == 0 || Len >= 1020)
        return false;
    std::wstring FinalStr(FinalBuf, Len);
    if (FinalStr.rfind(L"\\\\?\\UNC\\", 0) == 0)
        FinalStr = L"\\\\" + FinalStr.substr(8);
    else if (FinalStr.rfind(L"\\\\?\\", 0) == 0)
        FinalStr = FinalStr.substr(4);
    std::wstring NormRoot = VirtualFs::CanonicalizeDirPathW(VfsRoot);
    while (NormRoot.size() > 3 && (NormRoot.back() == L'\\' || NormRoot.back() == L'/'))
        NormRoot.pop_back();
    if (FinalStr.size() < NormRoot.size() || _wcsnicmp(FinalStr.c_str(), NormRoot.c_str(), NormRoot.size()) != 0)
        return false;
    if (FinalStr.size() == NormRoot.size())
        return true;
    wchar_t NextCh = FinalStr[NormRoot.size()];
    return NextCh == L'\\' || NextCh == L'/' || NormRoot.back() == L'\\';
}

NTSTATUS h_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);
    auto* HostIsb = IoStatusBlock ? (_IO_STATUS_BLOCK*)UcPtr(IoStatusBlock) : nullptr;
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostOffset = ByteOffset ? UcPtr(ByteOffset) : nullptr;
    auto HostKey = Key ? UcPtr(Key) : nullptr;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    uint64_t DevUc = 0, FileObjUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FileObjUc)) {
        if (Length > 0 && !Buffer)
            return (NTSTATUS)0xC000000DL;
        LONGLONG EffectiveOffset = 0;
        bool UsesFilePtr = false;
        if (!ResolveGuestDeviceByteOffset(FileObjUc, HostOffset, true, EffectiveOffset, UsesFilePtr))
            return (NTSTATUS)0xC000000DL;
        (void)UsesFilePtr;
        IoManager::ResetCallerIoEvent(Event);

        IoManager::AsyncGuestIoParams AsyncParams{};
        AsyncParams.AllowPendingReturn = !NtFileIsGuestDeviceFileObjectSync(FileObjUc);
        AsyncParams.OriginatingThreadUc = UnicornThread::GetCurrentEthreadUc();
        AsyncParams.CallerIosbGuestVa = (uint64_t)IoStatusBlock;
        AsyncParams.CallerEvent = Event;
        AsyncParams.ApcRoutineUc = (uint64_t)ApcRoutine;
        AsyncParams.ApcContextUc = (uint64_t)ApcContext;
        AsyncParams.BaseByteOffset = EffectiveOffset;
        AsyncParams.UpdateFileOffsetOnComplete = true;

        std::vector<uint8_t> Tmp(Length > 0 ? Length : 1u, 0);
        if (Length > 0 && Buffer) {
            if (Uc && uc_mem_read(Uc, (uint64_t)Buffer, Tmp.data(), Length) == UC_ERR_OK) {
            } else if (HostBuf) {
                memcpy(Tmp.data(), HostBuf, Length);
            }
        }
        ULONG BytesWritten = 0;
        const ULONG KeyVal = HostKey ? *HostKey : 0u;
        auto Res = IoManager::DispatchWrite(
            DevUc, FileObjUc, Length > 0 ? Tmp.data() : nullptr, Length, EffectiveOffset, &BytesWritten, KeyVal, &AsyncParams);
        if (Res.PendingDetached) {
            return (NTSTATUS)0x00000103L; // STATUS_PENDING
        }
        UpdateGuestDeviceFileOffset(FileObjUc, EffectiveOffset, Res.Information, Res.Status);
        NtFileWriteCallerIoStatusBlock(IoStatusBlock, HostIsb, Uc, Res.Status, Res.Information);
        IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock, AsyncParams.OriginatingThreadUc);
        return Res.Status;
    }

    if (!IsHandleInsideVfsRoot(FileHandle)) {
        Logger::Log("{YEL}\tNtWriteFile blocked on non-VFS handle=%p{RESET}\n", FileHandle);
        return (NTSTATUS)0xC0000022;
    }
    IoManager::ResetCallerIoEvent(Event);
    std::vector<uint8_t> BounceBuf(Length > 0 ? Length : 1u, 0);
    if (Length > 0 && Buffer && !UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buffer, BounceBuf.data(), Length)) {
        return STATUS_ACCESS_VIOLATION;
    }
    _IO_STATUS_BLOCK LocalIsb = {};
    auto Ret = __NtRoutine("NtWriteFile", FileHandle, (HANDLE)NULL, (PVOID)NULL, (PVOID)NULL,
        HostIsb ? &LocalIsb : nullptr, Length > 0 ? BounceBuf.data() : nullptr, Length, HostOffset, HostKey);
    if (HostIsb) *HostIsb = LocalIsb;
    if ((((uint32_t)Ret) >> 30) != 3u) {
        IoManager::DeliverGuestIoCompletionNotification(Event, ApcRoutine, ApcContext, IoStatusBlock);
    }
    return Ret;
}

NTSTATUS h_ZwFlushBuffersFile(HANDLE FileHandle, PVOID IoStatusBlock) {
    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);
    auto HostIsb = UcPtr(IoStatusBlock);
    if (DeviceTracker::IsGuestDeviceHandle(FileHandle)) {
        if (HostIsb) {
            auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
            Isb->Status = 0;
            Isb->Information = 0;
        }
        return 0;
    }
    if (!IsHandleInsideVfsRoot(FileHandle)) {
        Logger::Log("{YEL}\tZwFlushBuffersFile blocked on non-VFS handle=%p{RESET}\n", FileHandle);
        return (NTSTATUS)0xC0000022L;
    }
    return __NtRoutine("NtFlushBuffersFile", FileHandle, HostIsb);
}

NTSTATUS h_ZwOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes,
    PVOID IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions) {
    auto HostHandle = UcPtr(FileHandle);
    auto HostIsb = UcPtr(IoStatusBlock);
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    std::wstring RootedPath;
    NTSTATUS RootSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, RootedPath, nullptr);
    if (RootSt < 0) return RootSt;
    if (!RootedPath.empty()) {
        LocalName.Buffer = (PWSTR)RootedPath.c_str();
        LocalName.Length = (USHORT)(RootedPath.size() * sizeof(wchar_t));
        LocalName.MaximumLength = (USHORT)(LocalName.Length + sizeof(wchar_t));
        LocalOa.ObjectName = &LocalName;
    }

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;
    Logger::Log("{CYN}\tZwOpenFile: %ls{RESET}\n", PathStr ? PathStr : L"(null)");
    if (!HostHandle)
        return (NTSTATUS)0xC000000DL;

    if (PathStr && DeviceTracker::FindByName(PathStr) != 0) {
        HANDLE DevH = nullptr;
        NTSTATUS DevSt = DeviceTracker::OpenGuestDeviceHandle(PathStr, DevH, DesiredAccess, OpenOptions);
        if (DevSt >= 0) *HostHandle = DevH;
        if (HostIsb) { auto* Isb = (_IO_STATUS_BLOCK*)HostIsb; Isb->Status = DevSt; Isb->Information = (DevSt >= 0) ? 1 : 0; }
        return DevSt;
    }
    NTSTATUS DiskSt = 0;
    if (IoStorage::TryOpenSyntheticDisk(PathStr, HostHandle, HostIsb, DiskSt)) return DiskSt;

    bool VfsRejected = false;
    std::wstring LocalPath = PathStr ? VirtualFs::NtPathToLocalW(PathStr, &VfsRejected) : L"";
    if (VfsRejected) {
        return (NTSTATUS)0xC0000039L; // STATUS_OBJECT_PATH_INVALID
    }

    if (!LocalPath.empty() && VirtualFs::LocalExists(LocalPath)) {
        HANDLE H = VirtualFs::CreateLocalFile(LocalPath, DesiredAccess, 0, ShareAccess, 1, OpenOptions);
        if (H != INVALID_HANDLE_VALUE) {
            HandleManager::RegisterOwnedHostHandle(H);
            *HostHandle = H;
            if (HostIsb) {
                auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                Isb->Status = 0;
                Isb->Information = 1;
            }
            Logger::Log("  {GRN}VFS: opened {WHT}%ls {GRN}-> handle {WHT}%p{RESET}\n", LocalPath.c_str(), H);
            return 0;
        }
    }

    // Hermetic guard: never allow write/delete access or delete-on-close on real host files via ZwOpenFile
    if ((DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER)) != 0 ||
        (OpenOptions & 0x00001000) != 0) {
        Logger::Log("  {YEL}ZwOpenFile blocked host write/delete fallback: %ls{RESET}\n", PathStr ? PathStr : L"(null)");
        return !LocalPath.empty() ? (NTSTATUS)0xC0000034 : (NTSTATUS)0xC0000022;
    }

    std::wstring RewrittenStorage;
    UNICODE_STRING RewrittenName = {};
    RewriteSystemRootPath(LocalOa, RewrittenName, RewrittenStorage);

    ULONG SafeOptions = OpenOptions & ~(0x00010000);
    ACCESS_MASK SafeAccess = DesiredAccess;
    if (SafeOptions & (0x10 | 0x20))
        SafeAccess |= SYNCHRONIZE;

    auto Ret = __NtRoutine("NtOpenFile", HostHandle, SafeAccess, &LocalOa, HostIsb, ShareAccess, SafeOptions);
    if (Ret >= 0 && HostHandle && *HostHandle) {
        HandleManager::RegisterOwnedHostHandle(*HostHandle);
    }
    if (Ret == (NTSTATUS)0xC0000034 && HostHandle) {
        HANDLE SelfH = INVALID_HANDLE_VALUE;
        if (TryOpenPreservedDriverReadOnly(PathStr, DesiredAccess, 1, SelfH)) {
            HandleManager::RegisterOwnedHostHandle(SelfH);
            *HostHandle = SelfH;
            if (HostIsb) {
                auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                Isb->Status = 0;
                Isb->Information = 1;
            }
            Logger::Log("{GRN}\tPreserved driver self-open: %ls -> handle %p{RESET}\n", PathStr ? PathStr : L"(null)", SelfH);
            return 0;
        }
    }
    Logger::Log("{GRY}\tReturn: %08x{RESET}\n", Ret);
    if (Ret >= 0 && HostHandle && *HostHandle) {
        NtFileTrackCatRootDirHandle(*HostHandle, PathStr);
    }
    return Ret;
}

NTSTATUS h_ZwSetInformationFile(HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass) {
    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);
    ULONG Cls = (ULONG)FileInformationClass;
    if (Cls != 14 && !IsHandleInsideVfsRoot(FileHandle)) {
        Logger::Log("{YEL}\tZwSetInformationFile(class=%u) blocked on non-VFS handle=%p{RESET}\n", Cls, FileHandle);
        return (NTSTATUS)0xC0000022;
    }
    auto HostIsb = UcPtr(IoStatusBlock);
    auto HostInfo = UcPtr(FileInformation);
    return (NTSTATUS)__NtRoutine("NtSetInformationFile", FileHandle, HostIsb, HostInfo, Length, FileInformationClass);
}

static NTSTATUS SafeHostNtClose(HANDLE Handle) {
    __try {
        NTSTATUS Ret = __NtRoutine("NtClose", Handle);
        if (Ret >= 0)
            return STATUS_SUCCESS;
        if (Ret == (NTSTATUS)0xC0000008 || Ret == (NTSTATUS)0xC000008A)
            return STATUS_SUCCESS;
        return Ret;
    }
    __except (1) {
        return STATUS_SUCCESS;
    }
}

NTSTATUS h_ZwClose(HANDLE Handle) {
    Logger::Log("{CYN}\tClosing Kernel Handle : %llx{RESET}\n", Handle);
    NtFileUntrackCatRootDirHandle(Handle);
    if (!Handle)
        return STATUS_SUCCESS;
    ObUnregisterClosedHandle(Handle);
    if (DeviceTracker::IsGuestDeviceHandle(Handle)) {
        return DeviceTracker::CloseGuestDeviceHandle(Handle);
    }
    if (IoStorage::CloseDiskHandle(Handle)) return STATUS_SUCCESS;
    if (VRegHandleManager::IsVRegHandle(Handle)) {
        std::wstring RegPath = VRegHandleManager::GetPath(Handle);
        std::wstring NtKeyPath = RegPath.empty() ? L"" : VirtualReg::LocalRegPathToNtPath(RegPath);
        auto CmPre = CmCallbackManager::NotifyPreKeyHandleClose(Handle, NtKeyPath);
        if (CmPre.ShouldAbort()) return CmPre.Status;
        NtRegNotify::CancelWatchesForHandle(Handle);
        VRegHandleManager::FreeHandle(Handle);
        NTSTATUS CloseSt = CmCallbackManager::NotifyPostKeyHandleClose(CmPre, STATUS_SUCCESS);
        CmKeyObjects::ReleaseKeyHandle(Handle);
        return CloseSt;
    }
    std::wstring TrackedRegPath = VRegHandleManager::GetTrackedHostPath(Handle);
    CmCallbackManager::CmPreResult TrackedCmPre;
    if (!TrackedRegPath.empty()) {
        std::wstring NtKeyPath = VirtualReg::LocalRegPathToNtPath(TrackedRegPath);
        TrackedCmPre = CmCallbackManager::NotifyPreKeyHandleClose(Handle, NtKeyPath);
        if (TrackedCmPre.ShouldAbort()) return TrackedCmPre.Status;
        NtRegNotify::CancelWatchesForHandle(Handle);
        VRegHandleManager::UntrackHostHandle(Handle);
    }
    auto FinishTrackedKey = [&](NTSTATUS St) -> NTSTATUS {
        if (!TrackedRegPath.empty()) {
            St = CmCallbackManager::NotifyPostKeyHandleClose(TrackedCmPre, St);
            CmKeyObjects::ReleaseKeyHandle(Handle);
        }
        return St;
    };
    if (SectionHandleManager::IsSectionHandle(Handle)) {
        SectionHandleManager::FreeHandle(Handle);
        return STATUS_SUCCESS;
    }
    if (IsSyntheticSymbolicLinkHandle(Handle)) {
        FreeSyntheticSymbolicLinkHandle(Handle);
        return STATUS_SUCCESS;
    }
    ObjectDirectoryManager::OnEventHandleClosed(Handle);
    if (ObjectDirectoryManager::IsDirectoryHandle(Handle)) {
        ObjectDirectoryManager::FreeDirectoryHandle(Handle);
        return STATUS_SUCCESS;
    }
    if (SeSecurityOps::CloseSyntheticTokenHandle(Handle)) {
        return STATUS_SUCCESS;
    }
    if ((uintptr_t)Handle >= 0xFFFF000000000000ULL) {
        Logger::Log("{GRY}\tZwClose: skipping UC-space handle 0x%llx{RESET}\n", Handle);
        return STATUS_SUCCESS;
    }
    if (HandleManager::GetHandle((uintptr_t)Handle) || HandleManager::GetKernelObject((uintptr_t)Handle)) {
        Logger::Log("{GRY}\tZwClose: skipping HandleManager-tracked handle 0x%llx{RESET}\n", Handle);
        return STATUS_SUCCESS;
    }
    HANDLE RealVfsH = nullptr;
    if (VirtualFs::CloseTrackedVfsHandle(Handle, RealVfsH)) {
        HandleManager::UnregisterOwnedHostHandle(RealVfsH);
        return FinishTrackedKey(SafeHostNtClose(RealVfsH));
    }
    uint64_t MaskedHandle = (uint64_t)(uintptr_t)Handle & ~0x8000000000000000ULL;
    uint64_t DummyThrUc = 0, DummyTid = 0;
    if (LookupSyntheticProcessByHandle(Handle) || LookupSyntheticThreadByHandle(Handle, DummyThrUc, DummyTid) ||
        MaskedHandle == 0x110ULL || MaskedHandle == 0x180ULL) {
        return STATUS_SUCCESS;
    }
    if (!HandleManager::IsOwnedHostHandle(Handle)) {
        Logger::Log("{YEL}\tZwClose: rejecting unowned host handle 0x%llx -> STATUS_INVALID_HANDLE{RESET}\n", (unsigned long long)(uintptr_t)Handle);
        return FinishTrackedKey((NTSTATUS)0xC0000008L); // STATUS_INVALID_HANDLE
    }
    HandleManager::UnregisterOwnedHostHandle(Handle);
    return FinishTrackedKey(SafeHostNtClose(Handle));
}
