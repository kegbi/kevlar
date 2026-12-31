#include "virtual_fs.h"
#include "core/object/handle_manager.h"
#include "include/common.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <mutex>
#include <vector>

namespace fs = std::filesystem;

static std::wstring VfsRootW;
static std::wstring VregRootW;
static std::mutex VfsMutex;

struct TrackedVfsHandle {
    HANDLE HostHandle = nullptr;
    std::wstring RelPath;
    ACCESS_MASK DesiredAccess = 0;
    ULONG ShareAccess = 0;
    ULONG CreateOptions = 0;
    bool IsDir = false;
};
static std::mutex gVfsHandleMu;
static std::unordered_map<uintptr_t, TrackedVfsHandle> gVfsHandles;

static std::wstring StripVfsRootPrefix(const std::wstring& LocalPath) {
    if (VfsRootW.empty() || LocalPath.size() < VfsRootW.size())
        return L"";
    if (_wcsnicmp(LocalPath.c_str(), VfsRootW.c_str(), VfsRootW.size()) != 0)
        return L"";
    std::wstring Rel = LocalPath.substr(VfsRootW.size());
    while (!Rel.empty() && (Rel.front() == L'\\' || Rel.front() == L'/'))
        Rel.erase(Rel.begin());
    return Rel;
}

static void RecordTrackedVfsHandle(HANDLE H, const std::wstring& LocalPath, ACCESS_MASK DesiredAccess,
    ULONG ShareAccess, ULONG CreateOptions, bool IsDir)
{
    if (!H || H == INVALID_HANDLE_VALUE) return;
    std::wstring Rel = StripVfsRootPrefix(LocalPath);
    if (Rel.empty()) return;
    std::lock_guard<std::mutex> G(gVfsHandleMu);
    gVfsHandles[(uintptr_t)H] = TrackedVfsHandle{ H, Rel, DesiredAccess, ShareAccess, CreateOptions, IsDir };
}

static std::wstring ToWide(const std::string& S) {
    if (S.empty()) return L"";
    int Len = MultiByteToWideChar(CP_ACP, 0, S.c_str(), -1, nullptr, 0);
    std::wstring W(Len - 1, 0);
    MultiByteToWideChar(CP_ACP, 0, S.c_str(), -1, &W[0], Len);
    return W;
}

static void EnsureDirectoryExists(const std::wstring& Path) {
    fs::path P(Path);
    P = P.parent_path();
    if (!P.empty()) {
        std::error_code Ec;
        fs::create_directories(P, Ec);
    }
}

static std::wstring NormalizeSeparators(std::wstring S) {
    for (auto& Ch : S) {
        if (Ch == L'/') Ch = L'\\';
    }
    while (S.size() > 1 && S.back() == L'\\')
        S.pop_back();
    return S;
}

static bool IsIllegalPathChar(wchar_t Ch) {
    return Ch < 0x20 || Ch == L':' || Ch == L'*' || Ch == L'?' ||
           Ch == L'"' || Ch == L'<' || Ch == L'>' || Ch == L'|';
}

// Normalizes a relative NTFS subpath, skipping ".", rejecting illegal chars/ADS ":",
// and returning false if any ".." component would escape the sandbox root.
static bool NormalizeSafeRelativeSubPath(const std::wstring& Raw, std::wstring& OutRel) {
    OutRel.clear();
    std::vector<std::wstring> Parts;
    size_t I = 0;
    while (I < Raw.size()) {
        while (I < Raw.size() && (Raw[I] == L'\\' || Raw[I] == L'/')) ++I;
        if (I >= Raw.size()) break;
        size_t Start = I;
        while (I < Raw.size() && Raw[I] != L'\\' && Raw[I] != L'/') {
            if (IsIllegalPathChar(Raw[I])) return false;
            ++I;
        }
        std::wstring Seg = Raw.substr(Start, I - Start);
        if (Seg == L".") continue;
        if (Seg == L"..") {
            if (Parts.empty()) return false;
            Parts.pop_back();
            continue;
        }
        while (!Seg.empty() && (Seg.back() == L'.' || Seg.back() == L' '))
            Seg.pop_back();
        if (Seg.empty()) return false;
        Parts.push_back(std::move(Seg));
    }
    for (size_t K = 0; K < Parts.size(); ++K) {
        if (K > 0) OutRel.push_back(L'\\');
        OutRel += Parts[K];
    }
    return true;
}

static std::wstring SanitizeRegValueName(const wchar_t* RawName) {
    if (!RawName || !RawName[0]) return L"(Default)";
    std::wstring Out;
    for (const wchar_t* P = RawName; *P; ++P) {
        wchar_t Ch = *P;
        if (Ch < 0x20 || Ch == L'\\' || Ch == L'/' || Ch == L':' || Ch == L'*' ||
            Ch == L'?' || Ch == L'"' || Ch == L'<' || Ch == L'>' || Ch == L'|') {
            Out.push_back(L'_');
        } else {
            Out.push_back(Ch);
        }
    }
    while (!Out.empty() && (Out.back() == L'.' || Out.back() == L' '))
        Out.pop_back();
    if (Out.empty() || Out == L"." || Out == L"..") return L"_";
    return Out;
}

void VirtualFs::Initialize(const std::string& ExeDir, const std::string& DriverName) {
    std::string DrvNoExt = DriverName;
    auto Dot = DrvNoExt.find_last_of('.');
    if (Dot != std::string::npos)
        DrvNoExt = DrvNoExt.substr(0, Dot);

    std::string VfsBase = ExeDir + DrvNoExt + "\\";

    VfsRootW = ToWide(VfsBase + "vfs\\");
    VregRootW = ToWide(VfsBase + "vreg\\");

    std::error_code Ec;
    fs::create_directories(fs::path(VfsRootW) / L"C" / L"Windows" / L"System32" / L"drivers" / L"Logs", Ec);
    fs::create_directories(fs::path(VfsRootW) / L"C" / L"Windows" / L"System32" / L"config", Ec);
    fs::create_directories(fs::path(VfsRootW) / L"C" / L"ProgramData", Ec);

    fs::create_directories(fs::path(VregRootW) / L"HKEY_LOCAL_MACHINE" / L"SYSTEM" / L"CurrentControlSet" / L"Services", Ec);
    fs::create_directories(fs::path(VregRootW) / L"HKEY_LOCAL_MACHINE" / L"SOFTWARE" / L"Microsoft" / L"Windows NT" / L"CurrentVersion", Ec);
    fs::create_directories(fs::path(VregRootW) / L"HKEY_LOCAL_MACHINE" / L"HARDWARE" / L"DESCRIPTION" / L"System", Ec);

    VfsRootW = VirtualFs::CanonicalizeDirPathW(VfsRootW);
    VregRootW = VirtualFs::CanonicalizeDirPathW(VregRootW);

    Logger::Log("{GRN}VirtualFs initialized: {WHT}%ls{RESET}\n", VfsRootW.c_str());
    Logger::Log("{GRN}VirtualReg initialized: {WHT}%ls{RESET}\n", VregRootW.c_str());
}

static std::wstring StripWin32ExtendedPrefix(const std::wstring& Path) {
    if (Path.rfind(L"\\\\?\\UNC\\", 0) == 0)
        return L"\\\\" + Path.substr(8);
    if (Path.rfind(L"\\\\?\\", 0) == 0)
        return Path.substr(4);
    return Path;
}

static std::wstring EnsureTrailingBackslash(std::wstring Path) {
    if (!Path.empty() && Path.back() != L'\\' && Path.back() != L'/')
        Path.push_back(L'\\');
    return Path;
}

std::wstring VirtualFs::CanonicalizeDirPathW(const std::wstring& DirPath) {
    if (DirPath.empty())
        return L"";

    HANDLE H = CreateFileW(
        DirPath.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (H != INVALID_HANDLE_VALUE) {
        wchar_t StackBuf[1024] = {};
        DWORD Len = GetFinalPathNameByHandleW(H, StackBuf, 1020, FILE_NAME_NORMALIZED);
        std::wstring Resolved;
        if (Len > 0 && Len < 1020) {
            Resolved.assign(StackBuf, Len);
        } else if (Len >= 1020) {
            std::wstring DynBuf(Len + 4, L'\0');
            DWORD Len2 = GetFinalPathNameByHandleW(H, DynBuf.data(), Len + 2, FILE_NAME_NORMALIZED);
            if (Len2 > 0 && Len2 < Len + 2)
                Resolved.assign(DynBuf.data(), Len2);
        }
        CloseHandle(H);
        if (!Resolved.empty())
            return EnsureTrailingBackslash(StripWin32ExtendedPrefix(Resolved));
    }

    std::wstring Fallback = DirPath;
    DWORD FullLen = GetFullPathNameW(DirPath.c_str(), 0, nullptr, nullptr);
    if (FullLen > 0) {
        std::wstring FullBuf(FullLen + 2, L'\0');
        DWORD Written = GetFullPathNameW(DirPath.c_str(), FullLen + 1, FullBuf.data(), nullptr);
        if (Written > 0 && Written < FullLen + 1)
            Fallback.assign(FullBuf.data(), Written);
    }
    DWORD LongLen = GetLongPathNameW(Fallback.c_str(), nullptr, 0);
    if (LongLen > 0) {
        std::wstring LongBuf(LongLen + 2, L'\0');
        DWORD Written = GetLongPathNameW(Fallback.c_str(), LongBuf.data(), LongLen + 1);
        if (Written > 0 && Written < LongLen + 1)
            Fallback.assign(LongBuf.data(), Written);
    }
    return EnsureTrailingBackslash(StripWin32ExtendedPrefix(Fallback));
}

std::wstring VirtualFs::GetVfsRoot() { return VfsRootW; }
std::wstring VirtualFs::GetVregRoot() { return VregRootW; }

std::wstring VirtualFs::NtPathToLocalW(const wchar_t* NtPath, bool* OutRejected) {
    if (OutRejected) *OutRejected = false;
    if (!NtPath || !NtPath[0]) return L"";

    std::wstring Path(NtPath);

    if (Path.substr(0, 4) == L"\\??\\")
        Path = Path.substr(4);
    else if (Path.substr(0, 4) == L"\\\\?\\")
        Path = Path.substr(4);
    else if (_wcsnicmp(Path.c_str(), L"\\DosDevices\\", 12) == 0)
        Path = Path.substr(12);
    else if (_wcsnicmp(Path.c_str(), L"\\Device\\HarddiskVolume", 22) == 0) {
        size_t Pos = 22;
        while (Pos < Path.size() && iswdigit(Path[Pos]))
            Pos++;
        if (Pos > 22 && (Pos == Path.size() || Path[Pos] == L'\\' || Path[Pos] == L'/')) {
            std::string WinDir = GetHostWindowsDir();
            wchar_t SysDrive = (!WinDir.empty() && isalpha((unsigned char)WinDir[0]))
                ? (wchar_t)toupper((unsigned char)WinDir[0])
                : L'C';
            std::wstring Rest = (Pos < Path.size()) ? Path.substr(Pos) : L"\\";
            Path = std::wstring(1, SysDrive) + L":" + Rest;
        } else {
            return L"";
        }
    } else if (_wcsnicmp(Path.c_str(), L"\\Device\\", 8) == 0)
        return L"";

    if (_wcsnicmp(Path.c_str(), L"SystemRoot\\", 11) == 0 || _wcsnicmp(Path.c_str(), L"SystemRoot/", 11) == 0) {
        std::string WinDir = GetHostWindowsDir();
        std::wstring WinDirW(WinDir.begin(), WinDir.end());
        Path = WinDirW + Path.substr(11);
    } else if (_wcsnicmp(Path.c_str(), L"\\SystemRoot\\", 12) == 0 || _wcsnicmp(Path.c_str(), L"\\SystemRoot/", 12) == 0) {
        std::string WinDir = GetHostWindowsDir();
        std::wstring WinDirW(WinDir.begin(), WinDir.end());
        Path = WinDirW + Path.substr(12);
    }

    if (Path.size() >= 2 && iswalpha(Path[0]) && Path[1] == L':') {
        wchar_t Drive = towupper(Path[0]);
        std::wstring Rest = Path.substr(2);
        std::wstring SafeRel;
        if (!NormalizeSafeRelativeSubPath(Rest, SafeRel)) {
            if (OutRejected) *OutRejected = true;
            Logger::Log("{YEL}VFS: rejected unsafe/traversal path: %ls{RESET}\n", NtPath);
            return L"";
        }
        std::wstring Local = VfsRootW + Drive + (SafeRel.empty() ? L"" : (L"\\" + SafeRel));
        KevlarTelemetry::RecordVfsPath(Path);
        return Local;
    }

    return L"";
}

bool VirtualFs::LocalExists(const std::wstring& LocalPath) {
    if (LocalPath.empty()) return false;
    DWORD Attrs = GetFileAttributesW(LocalPath.c_str());
    return Attrs != INVALID_FILE_ATTRIBUTES;
}

std::wstring VirtualFs::NtPathToReadOnlyPathW(const wchar_t* NtPath) {
    if (!NtPath || !NtPath[0]) return L"";
    std::wstring Local = NtPathToLocalW(NtPath, nullptr);
    if (!Local.empty() && LocalExists(Local))
        return Local;

    std::wstring Path(NtPath);
    if (Path.substr(0, 4) == L"\\??\\" || Path.substr(0, 4) == L"\\\\?\\")
        Path = Path.substr(4);
    else if (_wcsnicmp(Path.c_str(), L"\\DosDevices\\", 12) == 0)
        Path = Path.substr(12);
    else if (_wcsnicmp(Path.c_str(), L"\\Device\\HarddiskVolume", 22) == 0) {
        size_t Pos = 22;
        while (Pos < Path.size() && iswdigit(Path[Pos])) Pos++;
        if (Pos > 22 && (Pos == Path.size() || Path[Pos] == L'\\' || Path[Pos] == L'/')) {
            std::string WinDir = GetHostWindowsDir();
            wchar_t SysDrive = (!WinDir.empty() && isalpha((unsigned char)WinDir[0]))
                ? (wchar_t)toupper((unsigned char)WinDir[0]) : L'C';
            std::wstring Rest = (Pos < Path.size()) ? Path.substr(Pos) : L"\\";
            Path = std::wstring(1, SysDrive) + L":" + Rest;
        } else {
            return L"";
        }
    } else if (_wcsnicmp(Path.c_str(), L"\\Device\\", 8) == 0) {
        return L"";
    }

    if (_wcsnicmp(Path.c_str(), L"SystemRoot\\", 11) == 0 || _wcsnicmp(Path.c_str(), L"SystemRoot/", 11) == 0) {
        std::string WinDir = GetHostWindowsDir();
        Path = std::wstring(WinDir.begin(), WinDir.end()) + Path.substr(11);
    } else if (_wcsnicmp(Path.c_str(), L"\\SystemRoot\\", 12) == 0 || _wcsnicmp(Path.c_str(), L"\\SystemRoot/", 12) == 0) {
        std::string WinDir = GetHostWindowsDir();
        Path = std::wstring(WinDir.begin(), WinDir.end()) + Path.substr(12);
    }

    if (Path.size() >= 2 && iswalpha(Path[0]) && Path[1] == L':') {
        wchar_t Drive = towupper(Path[0]);
        std::wstring SafeRel;
        if (!NormalizeSafeRelativeSubPath(Path.substr(2), SafeRel))
            return L"";
        std::wstring HostPath = std::wstring(1, Drive) + L":" + (SafeRel.empty() ? L"\\" : (L"\\" + SafeRel));
        if (GetFileAttributesW(HostPath.c_str()) != INVALID_FILE_ATTRIBUTES)
            return HostPath;
    }
    return L"";
}

HANDLE VirtualFs::CreateLocalFile(const std::wstring& LocalPath, ACCESS_MASK DesiredAccess,
    ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions) {
    if (LocalPath.empty()) return INVALID_HANDLE_VALUE;

    std::lock_guard<std::mutex> Lock(VfsMutex);

    const bool IsCreateDisp = (CreateDisposition == 0 || CreateDisposition == 2 || CreateDisposition == 3 || CreateDisposition == 5);
    if (IsCreateDisp) {
        EnsureDirectoryExists(LocalPath);
    }

    bool IsDir = (CreateOptions & 0x00000001) != 0;

    if (IsDir) {
        DWORD ExistingAttrs = GetFileAttributesW(LocalPath.c_str());
        bool DirExists = (ExistingAttrs != INVALID_FILE_ATTRIBUTES) && (ExistingAttrs & FILE_ATTRIBUTE_DIRECTORY);
        if (CreateDisposition == 2 && DirExists) { // FILE_CREATE
            SetLastError(ERROR_ALREADY_EXISTS);
            return INVALID_HANDLE_VALUE;
        }
        if (!IsCreateDisp && !DirExists) { // FILE_OPEN / FILE_OVERWRITE
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        if (IsCreateDisp && !DirExists) {
            std::error_code Ec;
            fs::create_directories(LocalPath, Ec);
        }
        HANDLE H = CreateFileW(LocalPath.c_str(),
            DesiredAccess & 0x001F01FF,
            ShareAccess,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr);
        if (H != INVALID_HANDLE_VALUE) {
            RecordTrackedVfsHandle(H, LocalPath, DesiredAccess, ShareAccess, CreateOptions, true);
        }
        return H;
    }

    DWORD Win32Access = 0;
    if (DesiredAccess & 0x80000000) Win32Access |= GENERIC_READ;
    if (DesiredAccess & 0x40000000) Win32Access |= GENERIC_WRITE;
    if (DesiredAccess & 0x20000000) Win32Access |= GENERIC_EXECUTE;
    if (DesiredAccess & 0x10000000) Win32Access |= GENERIC_ALL;
    if (DesiredAccess & 0x0001) Win32Access |= FILE_READ_DATA;
    if (DesiredAccess & 0x0002) Win32Access |= FILE_WRITE_DATA;
    if (DesiredAccess & 0x0004) Win32Access |= FILE_APPEND_DATA;

    DWORD Win32Disp;
    switch (CreateDisposition) {
    case 0: Win32Disp = CREATE_ALWAYS; break;      // FILE_SUPERSEDE
    case 1: Win32Disp = OPEN_EXISTING; break;      // FILE_OPEN
    case 2: Win32Disp = CREATE_NEW; break;         // FILE_CREATE
    case 3: Win32Disp = OPEN_ALWAYS; break;        // FILE_OPEN_IF
    case 4: Win32Disp = TRUNCATE_EXISTING; break;  // FILE_OVERWRITE
    case 5: Win32Disp = CREATE_ALWAYS; break;      // FILE_OVERWRITE_IF
    default: Win32Disp = OPEN_ALWAYS; break;
    }

    DWORD Attrs = FILE_ATTRIBUTE_NORMAL;
    if (FileAttributes) Attrs = FileAttributes;

    HANDLE H = CreateFileW(LocalPath.c_str(),
        Win32Access, ShareAccess, nullptr, Win32Disp, Attrs, nullptr);
    if (H != INVALID_HANDLE_VALUE) {
        RecordTrackedVfsHandle(H, LocalPath, DesiredAccess, ShareAccess, CreateOptions, false);
    }
    return H;
}

HANDLE VirtualFs::ResolveVfsHandle(HANDLE GuestHandle) {
    if (!GuestHandle || GuestHandle == INVALID_HANDLE_VALUE)
        return GuestHandle;
    std::lock_guard<std::mutex> G(gVfsHandleMu);
    auto It = gVfsHandles.find((uintptr_t)GuestHandle);
    return (It != gVfsHandles.end()) ? It->second.HostHandle : GuestHandle;
}

bool VirtualFs::CloseTrackedVfsHandle(HANDLE GuestHandle, HANDLE& OutHostHandle) {
    OutHostHandle = nullptr;
    if (!GuestHandle || GuestHandle == INVALID_HANDLE_VALUE)
        return false;
    std::lock_guard<std::mutex> G(gVfsHandleMu);
    auto It = gVfsHandles.find((uintptr_t)GuestHandle);
    if (It == gVfsHandles.end())
        return false;
    OutHostHandle = It->second.HostHandle;
    gVfsHandles.erase(It);
    return true;
}

void VirtualFs::ExportVfsHandleSnapshot(std::ostream& Out) {
    static const char kHex[] = "0123456789abcdef";
    std::lock_guard<std::mutex> G(gVfsHandleMu);
    char Buf[192] = {};
    for (const auto& [GuestH, Entry] : gVfsHandles) {
        int64_t FileOffset = 0;
        if (!Entry.IsDir && Entry.HostHandle && Entry.HostHandle != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER Zero{}, CurPos{};
            if (SetFilePointerEx(Entry.HostHandle, Zero, &CurPos, FILE_CURRENT)) {
                FileOffset = CurPos.QuadPart;
            }
        }
        std::string HexRel;
        HexRel.reserve(Entry.RelPath.size() * 4);
        for (wchar_t Ch : Entry.RelPath) {
            uint16_t V = (uint16_t)Ch;
            HexRel.push_back(kHex[(V >> 12) & 0xFu]);
            HexRel.push_back(kHex[(V >> 8) & 0xFu]);
            HexRel.push_back(kHex[(V >> 4) & 0xFu]);
            HexRel.push_back(kHex[V & 0xFu]);
        }
        snprintf(Buf, sizeof(Buf), "vfs_handle\t0x%llx\t0x%lx\t0x%lx\t0x%lx\t%u\t%lld\t",
            (unsigned long long)GuestH,
            (unsigned long)Entry.DesiredAccess,
            (unsigned long)Entry.ShareAccess,
            (unsigned long)Entry.CreateOptions,
            Entry.IsDir ? 1u : 0u,
            (long long)FileOffset);
        Out << Buf << (HexRel.empty() ? "-" : HexRel) << "\n";
    }
}

void VirtualFs::ImportVfsHandleSnapshotRow(uint64_t GuestHandle, uint32_t DesiredAccess, uint32_t ShareAccess,
    uint32_t CreateOptions, bool IsDir, int64_t FileOffset, const std::string& HexRelPath)
{
    if (!GuestHandle || VfsRootW.empty() || HexRelPath.empty() || HexRelPath == "-" || (HexRelPath.size() & 3u) != 0)
        return;
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return 10 + (C - 'a');
        if (C >= 'A' && C <= 'F') return 10 + (C - 'A');
        return -1;
    };
    std::wstring RelPath;
    RelPath.reserve(HexRelPath.size() / 4);
    for (size_t I = 0; I < HexRelPath.size(); I += 4) {
        int D0 = Nib(HexRelPath[I]), D1 = Nib(HexRelPath[I + 1]), D2 = Nib(HexRelPath[I + 2]), D3 = Nib(HexRelPath[I + 3]);
        if (D0 < 0 || D1 < 0 || D2 < 0 || D3 < 0) return;
        RelPath.push_back((wchar_t)((D0 << 12) | (D1 << 8) | (D2 << 4) | D3));
    }
    std::wstring SafeRel;
    if (!NormalizeSafeRelativeSubPath(RelPath, SafeRel) || SafeRel.empty())
        return;
    std::wstring FullPath = VfsRootW + SafeRel;
    std::lock_guard<std::mutex> Lock(VfsMutex);
    HANDLE NewH = INVALID_HANDLE_VALUE;
    if (IsDir) {
        NewH = CreateFileW(FullPath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    } else {
        EnsureDirectoryExists(FullPath);
        const bool WantsWrite = (DesiredAccess & (0x40000000u | 0x10000000u | 0x0002u | 0x0004u)) != 0;
        DWORD Win32Access = WantsWrite ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ;
        NewH = CreateFileW(FullPath.c_str(), Win32Access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (NewH != INVALID_HANDLE_VALUE && FileOffset > 0) {
            LARGE_INTEGER Seek{};
            Seek.QuadPart = FileOffset;
            SetFilePointerEx(NewH, Seek, nullptr, FILE_BEGIN);
        }
    }
    if (NewH == INVALID_HANDLE_VALUE) {
        Logger::Log("{YEL}VFS snapshot: failed to reopen %ls (err=%lu){RESET}\n", FullPath.c_str(), GetLastError());
        return;
    }
    HandleManager::RegisterOwnedHostHandle(NewH);
    std::lock_guard<std::mutex> G(gVfsHandleMu);
    gVfsHandles[(uintptr_t)GuestHandle] = TrackedVfsHandle{ NewH, SafeRel, DesiredAccess, ShareAccess, CreateOptions, IsDir };
    Logger::Log("{GRN}VFS snapshot: reopened guest=%llx -> host=%p (%ls off=%lld){RESET}\n",
        (unsigned long long)GuestHandle, NewH, SafeRel.c_str(), (long long)FileOffset);
}

void VirtualFs::ResetVfsHandles() {
    std::vector<HANDLE> ToClose;
    {
        std::lock_guard<std::mutex> G(gVfsHandleMu);
        for (const auto& [GuestH, Entry] : gVfsHandles) {
            (void)GuestH;
            if (Entry.HostHandle && Entry.HostHandle != INVALID_HANDLE_VALUE) {
                ToClose.push_back(Entry.HostHandle);
            }
        }
        gVfsHandles.clear();
    }
    for (HANDLE H : ToClose) {
        HandleManager::UnregisterOwnedHostHandle(H);
        CloseHandle(H);
    }
}

void VirtualReg::Initialize(const std::string& ExeDir, const std::string& DriverName) {
}

std::wstring VirtualReg::NtRegPathToLocalW(const wchar_t* NtPath) {
    if (!NtPath || !NtPath[0]) return L"";

    std::wstring Path(NtPath);

    auto SanitizeNtfsSubPath = [](const std::wstring& Sub, std::wstring& OutSafe) -> bool {
        std::wstring Mapped = Sub;
        for (wchar_t& Ch : Mapped) {
            if (Ch == L'/') Ch = L'\\';
            else if (Ch == L'?' || Ch == L'*' || Ch == L':' ||
                     Ch == L'<' || Ch == L'>' || Ch == L'|' || Ch == L'"') {
                Ch = L'#';
            }
        }
        return NormalizeSafeRelativeSubPath(Mapped, OutSafe);
    };

    if (_wcsnicmp(Path.c_str(), L"\\Registry\\Machine\\", 18) == 0) {
        std::wstring SafeSub;
        if (!SanitizeNtfsSubPath(Path.substr(18), SafeSub)) {
            Logger::Log("{YEL}VReg: rejected traversal path: %ls{RESET}\n", NtPath);
            return L"";
        }
        KevlarTelemetry::RecordVregPath(Path);
        return VregRootW + L"HKEY_LOCAL_MACHINE" + (SafeSub.empty() ? L"" : (L"\\" + SafeSub));
    }
    if (_wcsnicmp(Path.c_str(), L"\\Registry\\User\\", 15) == 0) {
        std::wstring SafeSub;
        if (!SanitizeNtfsSubPath(Path.substr(15), SafeSub)) {
            Logger::Log("{YEL}VReg: rejected traversal path: %ls{RESET}\n", NtPath);
            return L"";
        }
        KevlarTelemetry::RecordVregPath(Path);
        return VregRootW + L"HKEY_USERS" + (SafeSub.empty() ? L"" : (L"\\" + SafeSub));
    }

    return L"";
}

std::wstring VirtualReg::LocalRegPathToNtPath(const std::wstring& LocalRegPath) {
    std::wstring Clean = (LocalRegPath.rfind(L"\\\\?\\", 0) == 0) ? LocalRegPath.substr(4) : LocalRegPath;
    if (Clean.empty() || Clean.size() <= VregRootW.size())
        return L"";
    std::wstring Relative = Clean.substr(VregRootW.size());
    if (_wcsnicmp(Relative.c_str(), L"HKEY_LOCAL_MACHINE\\", 19) == 0)
        return L"\\Registry\\Machine\\" + Relative.substr(19);
    if (_wcsicmp(Relative.c_str(), L"HKEY_LOCAL_MACHINE") == 0)
        return L"\\Registry\\Machine";
    if (_wcsnicmp(Relative.c_str(), L"HKEY_USERS\\", 11) == 0)
        return L"\\Registry\\User\\" + Relative.substr(11);
    if (_wcsicmp(Relative.c_str(), L"HKEY_USERS") == 0)
        return L"\\Registry\\User";
    return L"";
}

std::wstring VirtualReg::ToLongFsPathW(const std::wstring& P) {
    if (P.size() < 200 || P.rfind(L"\\\\?\\", 0) == 0)
        return P;
    if (P.size() >= 3 && iswalpha(P[0]) && P[1] == L':' && P[2] == L'\\' &&
        P.find(L'/') == std::wstring::npos &&
        P.find(L"\\..\\") == std::wstring::npos &&
        P.find(L"\\.\\") == std::wstring::npos) {
        return std::wstring(L"\\\\?\\") + P;
    }
    wchar_t FullBuf[4096] = {};
    DWORD N = GetFullPathNameW(P.c_str(), 4088, FullBuf, nullptr);
    if (N > 0 && N < 4088)
        return std::wstring(L"\\\\?\\") + std::wstring(FullBuf, N);
    std::wstring Norm = P;
    for (wchar_t& Ch : Norm) {
        if (Ch == L'/') Ch = L'\\';
    }
    if (Norm.size() >= 2 && Norm[1] == L':')
        return std::wstring(L"\\\\?\\") + Norm;
    return Norm;
}

bool VirtualReg::IsKeyDeleted(const std::wstring& LocalPath) {
    if (LocalPath.empty()) return false;
    std::wstring Marker = ToLongFsPathW(LocalPath + L"\\.keydel");
    return GetFileAttributesW(Marker.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool VirtualReg::KeyExistsLocally(const std::wstring& LocalPath) {
    if (LocalPath.empty()) return false;
    std::wstring LongP = ToLongFsPathW(LocalPath);
    DWORD Attrs = GetFileAttributesW(LongP.c_str());
    return (Attrs != INVALID_FILE_ATTRIBUTES) && (Attrs & FILE_ATTRIBUTE_DIRECTORY) && !IsKeyDeleted(LocalPath);
}

bool VirtualReg::IsValueDeleted(const std::wstring& LocalPath, const wchar_t* ValueName) {
    if (LocalPath.empty()) return false;
    if (IsKeyDeleted(LocalPath)) return true;
    std::wstring ValName = SanitizeRegValueName(ValueName);
    std::wstring DelPath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regdel");
    return GetFileAttributesW(DelPath.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool VirtualReg::WriteValueToFile(const std::wstring& LocalPath, const wchar_t* ValueName,
    ULONG Type, const void* Data, ULONG DataSize) {
    if (LocalPath.empty()) return false;

    std::error_code Ec;
    fs::create_directories(ToLongFsPathW(LocalPath), Ec);
    DeleteFileW(ToLongFsPathW(LocalPath + L"\\.keydel").c_str());

    std::wstring ValName = SanitizeRegValueName(ValueName);
    DeleteFileW(ToLongFsPathW(LocalPath + L"\\" + ValName + L".regdel").c_str());
    std::wstring FilePath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regval");

    HANDLE H = CreateFileW(FilePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H == INVALID_HANDLE_VALUE) return false;

    const ULONG PayloadSz = (Data && DataSize > 0) ? DataSize : 0u;
    const ULONG TotalSz = (ULONG)(sizeof(ULONG) * 2) + PayloadSz;
    DWORD Written = 0;
    if (TotalSz <= 512) {
        uint8_t StackBuf[512];
        memcpy(StackBuf, &Type, sizeof(Type));
        memcpy(StackBuf + sizeof(Type), &DataSize, sizeof(DataSize));
        if (PayloadSz > 0) memcpy(StackBuf + sizeof(ULONG) * 2, Data, PayloadSz);
        WriteFile(H, StackBuf, TotalSz, &Written, nullptr);
    } else {
        std::vector<uint8_t> Buf(TotalSz);
        memcpy(Buf.data(), &Type, sizeof(Type));
        memcpy(Buf.data() + sizeof(Type), &DataSize, sizeof(DataSize));
        if (PayloadSz > 0) memcpy(Buf.data() + sizeof(ULONG) * 2, Data, PayloadSz);
        WriteFile(H, Buf.data(), TotalSz, &Written, nullptr);
    }
    CloseHandle(H);

    Logger::Log("{GRN}\tVReg: wrote %ls\\%ls (type=%d size=%d){RESET}\n", LocalPath.c_str(), ValName.c_str(), Type, DataSize);
    return true;
}

bool VirtualReg::DeleteValueFile(const std::wstring& LocalPath, const wchar_t* ValueName) {
    if (LocalPath.empty()) return false;
    std::wstring ValName = SanitizeRegValueName(ValueName);
    std::wstring FilePath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regval");
    bool HadLocal = (DeleteFileW(FilePath.c_str()) != FALSE);

    std::error_code Ec;
    fs::create_directories(ToLongFsPathW(LocalPath), Ec);
    std::wstring DelPath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regdel");
    HANDLE H = CreateFileW(DelPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H != INVALID_HANDLE_VALUE)
        CloseHandle(H);
    return HadLocal;
}

bool VirtualReg::DeleteKeyDir(const std::wstring& LocalPath) {
    if (LocalPath.empty()) return false;
    std::error_code Ec;
    bool Existed = KeyExistsLocally(LocalPath);
    const std::wstring LongDir = ToLongFsPathW(LocalPath);
    fs::remove_all(LongDir, Ec);
    fs::create_directories(LongDir, Ec);
    std::wstring Marker = ToLongFsPathW(LocalPath + L"\\.keydel");
    HANDLE H = CreateFileW(Marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H != INVALID_HANDLE_VALUE)
        CloseHandle(H);
    return Existed;
}

static bool ReadVRegHeaderAndPayload(
    HANDLE H, ULONG* OutType, ULONG* OutStoredSize, void* Data, ULONG DataSize) {
    ULONG StoredType = 0, StoredSize = 0;
    DWORD BytesRead = 0;
    const ULONG WantPayload = (Data && DataSize > 0) ? DataSize : 0u;
    if (WantPayload <= 504) {
        uint8_t StackBuf[512];
        const ULONG ToRead = (ULONG)(sizeof(ULONG) * 2) + WantPayload;
        if (!ReadFile(H, StackBuf, ToRead, &BytesRead, nullptr) || BytesRead < sizeof(ULONG) * 2) {
            return false;
        }
        memcpy(&StoredType, StackBuf, sizeof(ULONG));
        memcpy(&StoredSize, StackBuf + sizeof(ULONG), sizeof(ULONG));
        if (OutType) *OutType = StoredType;
        if (OutStoredSize) *OutStoredSize = StoredSize;
        if (Data && DataSize >= StoredSize && StoredSize > 0) {
            const ULONG GotPayload = BytesRead - (ULONG)(sizeof(ULONG) * 2);
            const ULONG CopyNow = (GotPayload < StoredSize) ? GotPayload : StoredSize;
            if (CopyNow > 0) memcpy(Data, StackBuf + sizeof(ULONG) * 2, CopyNow);
            if (CopyNow < StoredSize) {
                DWORD Extra = 0;
                ReadFile(H, static_cast<uint8_t*>(Data) + CopyNow, StoredSize - CopyNow, &Extra, nullptr);
            }
        }
        return true;
    }
    ULONG Hdr[2] = {};
    if (!ReadFile(H, Hdr, sizeof(Hdr), &BytesRead, nullptr) || BytesRead < sizeof(Hdr)) {
        return false;
    }
    StoredType = Hdr[0];
    StoredSize = Hdr[1];
    if (OutType) *OutType = StoredType;
    if (OutStoredSize) *OutStoredSize = StoredSize;
    if (Data && DataSize >= StoredSize && StoredSize > 0) {
        ReadFile(H, Data, StoredSize, &BytesRead, nullptr);
    }
    return true;
}

bool VirtualReg::ReadValueFromFile(const std::wstring& LocalPath, const wchar_t* ValueName,
    ULONG Type, void* Data, ULONG DataSize, ULONG* ResultSize) {
    if (LocalPath.empty() || IsValueDeleted(LocalPath, ValueName)) return false;

    std::wstring ValName = SanitizeRegValueName(ValueName);
    std::wstring FilePath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regval");

    HANDLE H = CreateFileW(FilePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H == INVALID_HANDLE_VALUE) return false;

    (void)Type;
    ReadVRegHeaderAndPayload(H, nullptr, ResultSize, Data, DataSize);
    CloseHandle(H);
    return true;
}

bool VirtualReg::ReadValueRaw(const std::wstring& LocalPath, const wchar_t* ValueName,
    ULONG* OutType, void* Data, ULONG DataSize, ULONG* OutDataSize) {
    if (LocalPath.empty() || IsValueDeleted(LocalPath, ValueName)) return false;

    std::wstring ValName = SanitizeRegValueName(ValueName);
    std::wstring FilePath = ToLongFsPathW(LocalPath + L"\\" + ValName + L".regval");

    HANDLE H = CreateFileW(FilePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H == INVALID_HANDLE_VALUE) return false;

    ReadVRegHeaderAndPayload(H, OutType, OutDataSize, Data, DataSize);
    CloseHandle(H);
    return true;
}

static std::mutex VRegHandleMutex;
static std::unordered_map<uint64_t, std::wstring> VRegHandleMap;
static std::unordered_map<uint64_t, std::wstring> TrackedHostRegHandleMap;
static uint64_t VRegHandleCounter = 0xFACE0001;

HANDLE VRegHandleManager::AllocateHandle(const std::wstring& RegistryPath) {
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    uint64_t Handle = VRegHandleCounter++;
    VRegHandleMap[Handle] = RegistryPath;
    return (HANDLE)Handle;
}

std::wstring VRegHandleManager::GetPath(HANDLE Handle) {
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    auto It = VRegHandleMap.find((uint64_t)Handle);
    if (It != VRegHandleMap.end())
        return It->second;
    return L"";
}

bool VRegHandleManager::IsVRegHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    return VRegHandleMap.count((uint64_t)Handle) != 0;
}

void VRegHandleManager::FreeHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    VRegHandleMap.erase((uint64_t)Handle);
}

void VRegHandleManager::TrackHostHandlePath(HANDLE HostHandle, const std::wstring& LocalRegPath) {
    if (!HostHandle || HostHandle == INVALID_HANDLE_VALUE || LocalRegPath.empty())
        return;
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    TrackedHostRegHandleMap[(uint64_t)HostHandle] = LocalRegPath;
}

std::wstring VRegHandleManager::GetTrackedHostPath(HANDLE HostHandle) {
    if (!HostHandle || HostHandle == INVALID_HANDLE_VALUE)
        return L"";
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    auto It = TrackedHostRegHandleMap.find((uint64_t)HostHandle);
    if (It != TrackedHostRegHandleMap.end())
        return It->second;
    return L"";
}

void VRegHandleManager::UntrackHostHandle(HANDLE HostHandle) {
    if (!HostHandle)
        return;
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    TrackedHostRegHandleMap.erase((uint64_t)HostHandle);
}

void VRegHandleManager::ResetAll() {
    std::lock_guard<std::mutex> Lock(VRegHandleMutex);
    VRegHandleMap.clear();
    TrackedHostRegHandleMap.clear();
    VRegHandleCounter = 0xFACE0001;
}
