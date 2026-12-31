#include "include/unaligned_io.h"
#include "nt_registry.h"
#include "nt_reg_notify.h"
#include "nt_query.h"
#include "api/ob/cm_callback.h"
#include "api/ob/ob_directory.h"
#include "core/registry/virtual_fs.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cwctype>
#include <map>
#include <vector>

static NTSTATUS ResolveRegPathChecked(OBJECT_ATTRIBUTES* UcOa, const wchar_t* ObjectNameBuf, std::wstring& OutPath) {
    OutPath.clear();
    if (!UcOa) {
        if (ObjectNameBuf) OutPath = ObjectNameBuf;
        return STATUS_SUCCESS;
    }
    NTSTATUS St = ObjectDirectoryManager::ResolveRootedNtPath(UcOa, OutPath, nullptr);
    if (St < 0) return St;
    if (OutPath.empty() && ObjectNameBuf) OutPath = ObjectNameBuf;
    return STATUS_SUCCESS;
}

static bool VRegHasValues(const std::wstring& LocalRegPath) {
    if (LocalRegPath.empty()) return false;
    std::error_code Ec;
    for (auto& Entry : std::filesystem::directory_iterator(VirtualReg::ToLongFsPathW(LocalRegPath), Ec)) {
        if (!Entry.is_directory()) {
            std::wstring Fn = Entry.path().filename().wstring();
            if (Fn.size() > 7 && Fn.substr(Fn.size() - 7) == L".regval")
                return true;
        }
    }
    return false;
}

static bool StartsWithInsensitive(const wchar_t* Path, const std::wstring& Prefix) {
    return Path && _wcsnicmp(Path, Prefix.c_str(), Prefix.size()) == 0;
}

static bool IsTpmRegistryKeyPath(const wchar_t* ResolvedPath) {
    if (!ResolvedPath) return false;
    return (StartsWithInsensitive(ResolvedPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TPM\\WMI") ||
        StartsWithInsensitive(ResolvedPath, L"\\Registry\\Machine\\System\\ControlSet001\\Services\\TPM\\WMI") ||
        StartsWithInsensitive(ResolvedPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tpm\\PlatformQuoteKeys") ||
        StartsWithInsensitive(ResolvedPath, L"\\Registry\\Machine\\System\\ControlSet001\\Services\\Tpm\\PlatformQuoteKeys"));
}

static bool PreferLocalDirKey(const wchar_t* ResolvedPath, const std::wstring& PreCheckPath) {
    if (!ResolvedPath || PreCheckPath.empty()) return false;
    const auto ActiveProf = KevlarTelemetry::GetProfileSnapshot();
    const bool IsPhysicalProfile = ActiveProf.Loaded &&
        !(ActiveProf.HypervisorPresent && ActiveProf.HypervisorVendor != "Microsoft Hv");
    if (!IsPhysicalProfile || !VirtualReg::KeyExistsLocally(PreCheckPath))
        return false;
    return (_wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI", 51) == 0 ||
        _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\ControlSet001\\Enum\\PCI", 47) == 0 ||
        _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TPM\\WMI", 55) == 0 ||
        _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\ControlSet001\\Services\\TPM\\WMI", 51) == 0 ||
        _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tpm\\PlatformQuoteKeys", 69) == 0 ||
        _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\System\\ControlSet001\\Services\\Tpm\\PlatformQuoteKeys", 65) == 0);
}

static void AutoPopulateBcdElement(const std::wstring& LocalRegPath, const wchar_t* NtPath) {
    if (!NtPath) return;
    std::wstring Path(NtPath);
    std::transform(Path.begin(), Path.end(), Path.begin(), ::towlower);

    auto ElementsPos = Path.find(L"\\elements\\");
    if (ElementsPos == std::wstring::npos) return;

    std::wstring ElementIdStr = Path.substr(ElementsPos + 10);
    auto SlashPos = ElementIdStr.find(L'\\');
    if (SlashPos != std::wstring::npos) ElementIdStr = ElementIdStr.substr(0, SlashPos);
    if (ElementIdStr.size() != 8) return;

    uint32_t ElementId = 0;
    try { ElementId = (uint32_t)std::stoul(ElementIdStr, nullptr, 16); } catch (...) { return; }

    uint32_t Format = (ElementId >> 24) & 0xF;

    if (Format == 6) {
        BYTE Val = 0;
        VirtualReg::WriteValueToFile(LocalRegPath, L"Element", 3, &Val, 1);
        Logger::Log("{GRN}\tBCD auto-populate: %ls Element=false (boolean){RESET}\n", ElementIdStr.c_str());
    } else if (Format == 5) {
        DWORD Val = 0;
        VirtualReg::WriteValueToFile(LocalRegPath, L"Element", 4, &Val, sizeof(Val));
        Logger::Log("{GRN}\tBCD auto-populate: %ls Element=0 (integer){RESET}\n", ElementIdStr.c_str());
    } else if (Format == 2) {
        wchar_t Val[] = L"";
        VirtualReg::WriteValueToFile(LocalRegPath, L"Element", 1, Val, sizeof(Val));
        Logger::Log("{GRN}\tBCD auto-populate: %ls Element=\"\" (string){RESET}\n", ElementIdStr.c_str());
    }
}

NTSTATUS h_ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    if (!KeyHandle || !UcPtr(KeyHandle)) return (NTSTATUS)0xC000000DL;
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;

    std::wstring FullPath;
    NTSTATUS PathSt = ResolveRegPathChecked(ObjectAttributes, PathStr, FullPath);
    if (PathSt < 0) return PathSt;
    const wchar_t* ResolvedPath = FullPath.empty() ? PathStr : FullPath.c_str();

    auto CmPre = CmCallbackManager::NotifyPreCreateOrOpenKeyEx(false, ResolvedPath, DesiredAccess);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    if (UnicornThread::IsCurrentForceAborted()) return (NTSTATUS)0xC0000120L; // STATUS_CANCELLED
    std::wstring NtKeyPathStr = ResolvedPath ? std::wstring(ResolvedPath) : L"";

    auto WriteKeyHandle = [&](HANDLE Val) {
        UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)KeyHandle, &Val, sizeof(Val));
    };

    HANDLE OutHandle = nullptr;
    std::wstring PreCheckPath = ResolvedPath ? VirtualReg::NtRegPathToLocalW(ResolvedPath) : L"";
    if (ResolvedPath) {
        if (!PreCheckPath.empty() && VirtualReg::IsKeyDeleted(PreCheckPath)) {
            Logger::Log("  {YEL}Open key (deleted in VReg): {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0xC0000034u);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC0000034);
        }
        if (!PreCheckPath.empty() && PreferLocalDirKey(ResolvedPath, PreCheckPath)) {
            OutHandle = VRegHandleManager::AllocateHandle(PreCheckPath);
            WriteKeyHandle(OutHandle);
            Logger::Log("  {GRN}VReg: preferring local key with values %ls{RESET}\n", PreCheckPath.c_str());
            Logger::Log("  {YEL}Open key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
        }
        if (KevlarGlobal::DisableTpm && IsTpmRegistryKeyPath(ResolvedPath)) {
            if (!PreCheckPath.empty() && VirtualReg::KeyExistsLocally(PreCheckPath)) {
                OutHandle = VRegHandleManager::AllocateHandle(PreCheckPath);
                WriteKeyHandle(OutHandle);
                Logger::Log("  {YEL}Open key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
                return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
            }
            Logger::Log("  {YEL}Open key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0xC0000034u);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC0000034);
        }
    }

    UNICODE_STRING ResolvedUs = {};
    if (!FullPath.empty()) {
        ResolvedUs.Buffer = (PWSTR)FullPath.c_str();
        ResolvedUs.Length = (USHORT)(FullPath.size() * sizeof(wchar_t));
        ResolvedUs.MaximumLength = (USHORT)((FullPath.size() + 1) * sizeof(wchar_t));
        LocalOa.RootDirectory = nullptr;
        LocalOa.ObjectName = &ResolvedUs;
    }

    ACCESS_MASK HostAccess = (DesiredAccess & ~(KEY_WRITE | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER | KEY_CREATE_SUB_KEY | KEY_SET_VALUE)) | KEY_READ;
    auto Ret = __NtRoutine("NtOpenKey", &OutHandle, HostAccess, &LocalOa);
    if (Ret == 0 && OutHandle) {
        HandleManager::RegisterOwnedHostHandle(OutHandle);
        if (!PreCheckPath.empty()) VRegHandleManager::TrackHostHandlePath(OutHandle, PreCheckPath);
    }

    if (Ret != 0 && ResolvedPath) {
        std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(ResolvedPath);
        if (!LocalRegPath.empty()) {
            if (VirtualReg::KeyExistsLocally(LocalRegPath)) {
                Logger::Log("  {GRN}VReg: found local key %ls{RESET}\n", LocalRegPath.c_str());
                OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                Ret = 0;
            } else if (Ret == (NTSTATUS)0xC0000034 && _wcsnicmp(ResolvedPath, L"\\Registry\\Machine\\BCD", 21) == 0) {
                std::error_code Ec;
                std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalRegPath), Ec);
                if (!Ec) {
                    Logger::Log("  {GRN}VReg: auto-created BCD key %ls{RESET}\n", LocalRegPath.c_str());
                    AutoPopulateBcdElement(LocalRegPath, ResolvedPath);
                    OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                    Ret = 0;
                }
            } else if (Ret == (NTSTATUS)0xC0000034 && _wcsnicmp(ResolvedPath, L"\\Registry\\User\\", 15) == 0) {
                std::error_code Ec;
                std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalRegPath), Ec);
                if (!Ec) {
                    Logger::Log("  {GRN}VReg: auto-created User key %ls{RESET}\n", LocalRegPath.c_str());
                    OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                    Ret = 0;
                }
            }
        }
    }

    if (Ret >= 0) {
        WriteKeyHandle(OutHandle);
    }

    Logger::Log("  {YEL}Open key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath ? ResolvedPath : L"(null)", Ret);
    return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, (Ret >= 0) ? OutHandle : nullptr, NtKeyPathStr, Ret);
}

NTSTATUS h_ZwFlushKey(PHANDLE KeyHandle) {
    (void)KeyHandle;
    return 0;
}

NTSTATUS h_ZwSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize) {
    (void)TitleIndex;
    auto HostValName = UcPtr(ValueName);
    UNICODE_STRING LocalValName = {};
    if (HostValName) {
        LocalValName = *HostValName;
        LocalValName.Buffer = UcPtr(LocalValName.Buffer);
    }
    auto HostData = UcPtr(Data);
    std::wstring ValNameStr = (LocalValName.Buffer && LocalValName.Length > 0)
        ? std::wstring(LocalValName.Buffer, LocalValName.Length / sizeof(wchar_t))
        : L"";
    Logger::Log("{CYN}\tZwSetValueKey: %ls{RESET}\n", ValNameStr.c_str());

    std::wstring RegPath = VRegHandleManager::IsVRegHandle(KeyHandle)
        ? VRegHandleManager::GetPath(KeyHandle)
        : VRegHandleManager::GetTrackedHostPath(KeyHandle);
    std::wstring NtKeyPath = RegPath.empty() ? L"" : VirtualReg::LocalRegPathToNtPath(RegPath);
    auto CmPre = CmCallbackManager::NotifyPreSetValueKey(KeyHandle, NtKeyPath, ValNameStr, TitleIndex, Type, HostData, DataSize);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    if (UnicornThread::IsCurrentForceAborted()) return (NTSTATUS)0xC0000120L; // STATUS_CANCELLED
    HostData = UcPtr(Data);

    NTSTATUS St = (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    if (!RegPath.empty()) {
        VirtualReg::WriteValueToFile(RegPath, ValNameStr.c_str(), Type, HostData, DataSize);
        St = 0;
        NtRegNotify::NotifyPathMutated(NtKeyPath, 0x4u);
    }
    return CmCallbackManager::NotifyPostSetValueKey(CmPre, St);
}

NTSTATUS h_ZwDeleteKey(HANDLE KeyHandle) {
    if (!KeyHandle)
        return (NTSTATUS)0xC0000008; // STATUS_INVALID_HANDLE
    std::wstring RegPath = VRegHandleManager::IsVRegHandle(KeyHandle)
        ? VRegHandleManager::GetPath(KeyHandle)
        : VRegHandleManager::GetTrackedHostPath(KeyHandle);
    std::wstring NtKeyPath = RegPath.empty() ? L"" : VirtualReg::LocalRegPathToNtPath(RegPath);
    auto CmPre = CmCallbackManager::NotifyPreDeleteKey(KeyHandle, NtKeyPath);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    NTSTATUS St = (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    if (!RegPath.empty()) {
        VirtualReg::DeleteKeyDir(RegPath);
        St = 0;
        NtRegNotify::NotifyPathMutated(NtKeyPath, 0x1u);
    }
    return CmCallbackManager::NotifyPostDeleteKey(CmPre, St);
}

namespace {

struct OverlayValueItem {
    std::wstring Name; // L"" for default value
    ULONG Type = 0;
    std::vector<uint8_t> Data;
};

std::wstring LowerWide(const std::wstring& In) {
    std::wstring Out = In;
    for (wchar_t& C : Out) C = (wchar_t)towlower(C);
    return Out;
}

bool ShouldExposeUnderlyingHostKey(const std::wstring& RegPath) {
    if (RegPath.empty() || VirtualReg::IsKeyDeleted(RegPath))
        return false;
    std::wstring NtPath = VirtualReg::LocalRegPathToNtPath(RegPath);
    if (NtPath.empty())
        return false;
    if (KevlarGlobal::DisableTpm && IsTpmRegistryKeyPath(NtPath.c_str()))
        return false;
    if (PreferLocalDirKey(NtPath.c_str(), RegPath))
        return false;
    return true;
}

HANDLE AcquireOverlayReadOnlyHostKey(HANDLE KeyHandle, bool IsPureVReg, const std::wstring& RegPath, bool& OutMustClose) {
    OutMustClose = false;
    if (!ShouldExposeUnderlyingHostKey(RegPath))
        return nullptr;
    if (!IsPureVReg)
        return KeyHandle;
    std::wstring NtPath = VirtualReg::LocalRegPathToNtPath(RegPath);
    if (NtPath.empty())
        return nullptr;
    UNICODE_STRING TmpUs = {};
    TmpUs.Buffer = (PWSTR)NtPath.c_str();
    TmpUs.Length = (USHORT)(NtPath.size() * sizeof(wchar_t));
    TmpUs.MaximumLength = (USHORT)((NtPath.size() + 1) * sizeof(wchar_t));
    OBJECT_ATTRIBUTES TmpOa = {};
    TmpOa.Length = sizeof(OBJECT_ATTRIBUTES);
    TmpOa.Attributes = 0x40;
    TmpOa.ObjectName = &TmpUs;
    HANDLE Opened = nullptr;
    if (__NtRoutine("NtOpenKey", &Opened, (ACCESS_MASK)KEY_READ, &TmpOa) == 0 && Opened) {
        OutMustClose = true;
        return Opened;
    }
    return nullptr;
}

void CollectOverlaySubKeys(HANDLE KeyHandle, bool IsPureVReg, const std::wstring& RegPath, std::vector<std::wstring>& OutSubKeys) {
    OutSubKeys.clear();
    std::map<std::wstring, std::wstring> Merged; // lower -> display

    bool MustCloseHost = false;
    HANDLE HostH = AcquireOverlayReadOnlyHostKey(KeyHandle, IsPureVReg, RegPath, MustCloseHost);
    if (HostH) {
        std::vector<uint8_t> Buf(1024, 0);
        for (ULONG Idx = 0; Idx < 65536u; ++Idx) {
            ULONG ResLen = 0;
            NTSTATUS St = __NtRoutine("NtEnumerateKey", HostH, Idx, 0u /*KeyBasicInformation*/, Buf.data(), (ULONG)Buf.size(), &ResLen);
            if ((St == (NTSTATUS)0x80000005L || St == (NTSTATUS)0xC0000023L) && ResLen > Buf.size() && ResLen <= 0x100000u) {
                Buf.assign(ResLen + 16u, 0);
                St = __NtRoutine("NtEnumerateKey", HostH, Idx, 0u, Buf.data(), (ULONG)Buf.size(), &ResLen);
            }
            if (St < 0)
                break;
            ULONG NameBytes = ReadLe<ULONG>(Buf.data() + 12);
            if (16u + NameBytes > Buf.size())
                continue;
            std::wstring SubName((const wchar_t*)(Buf.data() + 16), NameBytes / sizeof(wchar_t));
            if (!RegPath.empty() && VirtualReg::IsKeyDeleted(RegPath + L"\\" + SubName))
                continue;
            Merged[LowerWide(SubName)] = SubName;
        }
        if (MustCloseHost) {
            __NtRoutine("NtClose", HostH);
        }
    }

    if (!RegPath.empty() && !VirtualReg::IsKeyDeleted(RegPath)) {
        std::error_code Ec;
        for (const auto& Entry : std::filesystem::directory_iterator(VirtualReg::ToLongFsPathW(RegPath), Ec)) {
            if (!Entry.is_directory())
                continue;
            std::wstring SubFull = Entry.path().wstring();
            if (VirtualReg::IsKeyDeleted(SubFull))
                continue;
            std::wstring SubName = Entry.path().filename().wstring();
            Merged[LowerWide(SubName)] = SubName;
        }
    }

    OutSubKeys.reserve(Merged.size());
    for (auto& Kv : Merged) {
        OutSubKeys.push_back(std::move(Kv.second));
    }
}

void CollectOverlayValues(HANDLE KeyHandle, bool IsPureVReg, const std::wstring& RegPath, std::vector<OverlayValueItem>& OutValues) {
    OutValues.clear();
    std::map<std::wstring, OverlayValueItem> Merged; // lower -> item

    bool MustCloseHost = false;
    HANDLE HostH = AcquireOverlayReadOnlyHostKey(KeyHandle, IsPureVReg, RegPath, MustCloseHost);
    if (HostH) {
        std::vector<uint8_t> Buf(4096, 0);
        for (ULONG Idx = 0; Idx < 65536u; ++Idx) {
            ULONG ResLen = 0;
            NTSTATUS St = __NtRoutine("NtEnumerateValueKey", HostH, Idx, 1u /*KeyValueFullInformation*/, Buf.data(), (ULONG)Buf.size(), &ResLen);
            if ((St == (NTSTATUS)0x80000005L || St == (NTSTATUS)0xC0000023L) && ResLen > Buf.size() && ResLen <= 0x4000000u) {
                Buf.assign(ResLen + 32u, 0);
                St = __NtRoutine("NtEnumerateValueKey", HostH, Idx, 1u, Buf.data(), (ULONG)Buf.size(), &ResLen);
            }
            if (St < 0)
                break;
            ULONG ValType = ReadLe<ULONG>(Buf.data() + 4);
            ULONG DataOff = ReadLe<ULONG>(Buf.data() + 8);
            ULONG DataLen = ReadLe<ULONG>(Buf.data() + 12);
            ULONG NameBytes = ReadLe<ULONG>(Buf.data() + 16);
            if (20u + NameBytes > Buf.size() || DataOff > Buf.size() || DataLen > Buf.size() - DataOff)
                continue;
            std::wstring ValName((const wchar_t*)(Buf.data() + 20), NameBytes / sizeof(wchar_t));
            if (!RegPath.empty() && VirtualReg::IsValueDeleted(RegPath, ValName.c_str()))
                continue;
            OverlayValueItem Item;
            Item.Name = ValName;
            Item.Type = ValType;
            if (DataLen > 0) {
                Item.Data.assign(Buf.data() + DataOff, Buf.data() + DataOff + DataLen);
            }
            Merged[LowerWide(ValName)] = std::move(Item);
        }
        if (MustCloseHost) {
            __NtRoutine("NtClose", HostH);
        }
    }

    if (!RegPath.empty() && !VirtualReg::IsKeyDeleted(RegPath)) {
        std::error_code Ec;
        for (const auto& Entry : std::filesystem::directory_iterator(VirtualReg::ToLongFsPathW(RegPath), Ec)) {
            if (Entry.is_directory())
                continue;
            std::wstring Fn = Entry.path().filename().wstring();
            if (Fn.size() <= 7 || _wcsicmp(Fn.c_str() + (Fn.size() - 7), L".regval") != 0)
                continue;
            std::wstring RawStem = Fn.substr(0, Fn.size() - 7);
            std::wstring ValName = (_wcsicmp(RawStem.c_str(), L"(Default)") == 0) ? L"" : RawStem;
            if (VirtualReg::IsValueDeleted(RegPath, ValName.c_str()))
                continue;

            const std::wstring EntryLongPath = VirtualReg::ToLongFsPathW(Entry.path().wstring());
            HANDLE HFile = CreateFileW(EntryLongPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            if (HFile == INVALID_HANDLE_VALUE)
                continue;
            ULONG StoredType = 0, StoredDataSize = 0;
            DWORD BytesRead = 0;
            bool HdrOk = ReadFile(HFile, &StoredType, sizeof(StoredType), &BytesRead, nullptr) && BytesRead == sizeof(StoredType) &&
                         ReadFile(HFile, &StoredDataSize, sizeof(StoredDataSize), &BytesRead, nullptr) && BytesRead == sizeof(StoredDataSize);
            if (!HdrOk || StoredDataSize > 0x4000000u) {
                CloseHandle(HFile);
                continue;
            }
            OverlayValueItem Item;
            Item.Name = ValName;
            Item.Type = StoredType;
            if (StoredDataSize > 0) {
                Item.Data.assign(StoredDataSize, 0);
                DWORD TotalRead = 0;
                while (TotalRead < StoredDataSize) {
                    DWORD Chunk = 0;
                    if (!ReadFile(HFile, Item.Data.data() + TotalRead, StoredDataSize - TotalRead, &Chunk, nullptr) || Chunk == 0)
                        break;
                    TotalRead += Chunk;
                }
                Item.Data.resize(TotalRead);
            }
            CloseHandle(HFile);
            Merged[LowerWide(ValName)] = std::move(Item);
        }
    }

    OutValues.reserve(Merged.size());
    for (auto& Kv : Merged) {
        OutValues.push_back(std::move(Kv.second));
    }
}

} // namespace

NTSTATUS h_ZwEnumerateKey(HANDLE KeyHandle, ULONG Index, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength) {
    auto HostResLen = ResultLength ? UcPtr(ResultLength) : nullptr;
    auto HostInfo = KeyInformation ? UcPtr(KeyInformation) : nullptr;
    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    std::wstring RegPath = IsPureVReg ? VRegHandleManager::GetPath(KeyHandle) : VRegHandleManager::GetTrackedHostPath(KeyHandle);

    if (IsPureVReg || !RegPath.empty()) {
        if (!RegPath.empty() && VirtualReg::IsKeyDeleted(RegPath)) {
            return (NTSTATUS)0xC000017CL; // STATUS_KEY_DELETED
        }
        std::vector<std::wstring> SubDirs;
        CollectOverlaySubKeys(KeyHandle, IsPureVReg, RegPath, SubDirs);

        if (Index >= (ULONG)SubDirs.size()) {
            if (HostResLen) *HostResLen = 0;
            return (NTSTATUS)0x8000001AL; // STATUS_NO_MORE_ENTRIES
        }
        const std::wstring& SubName = SubDirs[Index];
        ULONG NameBytes = (ULONG)(SubName.size() * sizeof(wchar_t));
        if (KeyInformationClass == 0) { // KeyBasicInformation
            ULONG Required = 16u + NameBytes;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            WriteLe<ULONG>(Out + 12, static_cast<ULONG>(NameBytes));
            if (NameBytes > 0) memcpy(Out + 16, SubName.c_str(), NameBytes);
            return 0;
        } else if (KeyInformationClass == 1) { // KeyNodeInformation
            ULONG Required = 24u + NameBytes;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            WriteLe<ULONG>(Out + 12, static_cast<ULONG>(0xFFFFFFFFu));
            WriteLe<ULONG>(Out + 20, static_cast<ULONG>(NameBytes));
            if (NameBytes > 0) memcpy(Out + 24, SubName.c_str(), NameBytes);
            return 0;
        } else if (KeyInformationClass == 2) { // KeyFullInformation
            ULONG Required = 44u;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            std::wstring ChildPath = RegPath.empty() ? L"" : (RegPath + L"\\" + SubName);
            std::vector<std::wstring> GrandSubs;
            std::vector<OverlayValueItem> ChildVals;
            CollectOverlaySubKeys(nullptr, true, ChildPath, GrandSubs);
            CollectOverlayValues(nullptr, true, ChildPath, ChildVals);
            ULONG MaxSub = 0, MaxValName = 0, MaxValData = 0;
            for (const auto& S : GrandSubs) {
                ULONG Nb = (ULONG)(S.size() * sizeof(wchar_t));
                if (Nb > MaxSub) MaxSub = Nb;
            }
            for (const auto& V : ChildVals) {
                ULONG Vnb = (ULONG)(V.Name.size() * sizeof(wchar_t));
                if (Vnb > MaxValName) MaxValName = Vnb;
                if ((ULONG)V.Data.size() > MaxValData) MaxValData = (ULONG)V.Data.size();
            }
            WriteLe<ULONG>(Out + 0x0C, static_cast<ULONG>(0xFFFFFFFFu));
            WriteLe<ULONG>(Out + 0x14, static_cast<ULONG>((ULONG)GrandSubs.size()));
            WriteLe<ULONG>(Out + 0x18, static_cast<ULONG>(MaxSub));
            WriteLe<ULONG>(Out + 0x20, static_cast<ULONG>((ULONG)ChildVals.size()));
            WriteLe<ULONG>(Out + 0x24, static_cast<ULONG>(MaxValName));
            WriteLe<ULONG>(Out + 0x28, static_cast<ULONG>(MaxValData));
            return 0;
        }
        return (NTSTATUS)0xC000000DL;
    }
    return (NTSTATUS)__NtRoutine("NtEnumerateKey", KeyHandle, Index, KeyInformationClass, HostInfo, Length, HostResLen);
}

NTSTATUS h_ZwEnumerateValueKey(HANDLE KeyHandle, ULONG Index, uint32_t KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, PULONG ResultLength) {
    auto HostInfo = KeyValueInformation ? UcPtr(KeyValueInformation) : nullptr;
    auto HostResLen = ResultLength ? UcPtr(ResultLength) : nullptr;
    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    std::wstring RegPath = IsPureVReg ? VRegHandleManager::GetPath(KeyHandle) : VRegHandleManager::GetTrackedHostPath(KeyHandle);

    if (IsPureVReg || !RegPath.empty()) {
        if (!RegPath.empty() && VirtualReg::IsKeyDeleted(RegPath)) {
            return (NTSTATUS)0xC000017CL; // STATUS_KEY_DELETED
        }
        std::vector<OverlayValueItem> Values;
        CollectOverlayValues(KeyHandle, IsPureVReg, RegPath, Values);

        if (Index >= (ULONG)Values.size()) {
            if (HostResLen) *HostResLen = 0;
            return (NTSTATUS)0x8000001AL; // STATUS_NO_MORE_ENTRIES
        }

        const auto& Item = Values[Index];
        return NtQueryDetail::FormatRegistryValueInfo(
            KeyValueInformationClass,
            Item.Name,
            Item.Type,
            Item.Data.empty() ? nullptr : Item.Data.data(),
            (ULONG)Item.Data.size(),
            HostInfo,
            KeyValueInformation != nullptr,
            Length,
            HostResLen);
    }
    return (NTSTATUS)__NtRoutine("NtEnumerateValueKey", KeyHandle, Index, KeyValueInformationClass, HostInfo, Length, HostResLen);
}

NTSTATUS h_ZwDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName) {
    auto HostValName = UcPtr(ValueName);
    UNICODE_STRING LocalValName = {};
    if (HostValName) {
        LocalValName = *HostValName;
        LocalValName.Buffer = UcPtr(LocalValName.Buffer);
    }
    std::wstring ValNameStr = (LocalValName.Buffer && LocalValName.Length > 0)
        ? std::wstring(LocalValName.Buffer, LocalValName.Length / sizeof(wchar_t))
        : L"";
    Logger::Log("{CYN}\tZwDeleteValueKey: %ls{RESET}\n", ValNameStr.c_str());

    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    std::wstring RegPath = IsPureVReg ? VRegHandleManager::GetPath(KeyHandle) : VRegHandleManager::GetTrackedHostPath(KeyHandle);
    std::wstring NtKeyPath = RegPath.empty() ? L"" : VirtualReg::LocalRegPathToNtPath(RegPath);
    auto CmPre = CmCallbackManager::NotifyPreDeleteValueKey(KeyHandle, NtKeyPath, ValNameStr);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    NTSTATUS St = (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    if (IsPureVReg || !RegPath.empty()) {
        if (RegPath.empty() || VirtualReg::IsKeyDeleted(RegPath)) {
            St = (NTSTATUS)0xC000017CL;
        } else {
            std::vector<OverlayValueItem> Values;
            CollectOverlayValues(KeyHandle, IsPureVReg, RegPath, Values);
            std::wstring TargetLow = LowerWide(ValNameStr);
            bool ExistsInOverlay = false;
            for (const auto& V : Values) {
                if (LowerWide(V.Name) == TargetLow) {
                    ExistsInOverlay = true;
                    break;
                }
            }
            if (!ExistsInOverlay) {
                St = (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
            } else {
                VirtualReg::DeleteValueFile(RegPath, ValNameStr.c_str());
                St = 0;
                NtRegNotify::NotifyPathMutated(NtKeyPath, 0x4u);
            }
        }
    }
    return CmCallbackManager::NotifyPostDeleteValueKey(CmPre, St);
}

NTSTATUS h_ZwCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes,
    ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition) {
    (void)TitleIndex; (void)Class; (void)CreateOptions;
    if (!KeyHandle || !UcPtr(KeyHandle)) return (NTSTATUS)0xC000000D;
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;
    std::wstring FullPath;
    NTSTATUS PathSt = ResolveRegPathChecked(ObjectAttributes, PathStr, FullPath);
    if (PathSt < 0) return PathSt;
    const wchar_t* ResolvedPath = FullPath.empty() ? PathStr : FullPath.c_str();
    if (!ResolvedPath || !ResolvedPath[0])
        return (NTSTATUS)0xC0000033; // STATUS_OBJECT_NAME_INVALID

    auto CmPre = CmCallbackManager::NotifyPreCreateOrOpenKeyEx(true, ResolvedPath, DesiredAccess);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    if (UnicornThread::IsCurrentForceAborted()) return (NTSTATUS)0xC0000120L; // STATUS_CANCELLED
    std::wstring NtKeyPathStr = ResolvedPath ? std::wstring(ResolvedPath) : L"";

    auto WriteKeyOut = [&](HANDLE H, ULONG Disp) {
        auto* CurUc = UnicornThread::GetCurrentEngine();
        UnicornMem::WriteGuestBytes(CurUc, (uint64_t)KeyHandle, &H, sizeof(H));
        if (Disposition) {
            UnicornMem::WriteGuestBytes(CurUc, (uint64_t)Disposition, &Disp, sizeof(Disp));
        }
    };

    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(ResolvedPath);

    if (KevlarGlobal::DisableTpm && IsTpmRegistryKeyPath(ResolvedPath)) {
        if (!LocalRegPath.empty()) {
            bool Existed = VirtualReg::KeyExistsLocally(LocalRegPath);
            std::error_code Ec;
            std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalRegPath), Ec);
            DeleteFileW(VirtualReg::ToLongFsPathW(LocalRegPath + L"\\.keydel").c_str());
            if (!Ec) {
                HANDLE OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                WriteKeyOut(OutHandle, Existed ? 2u : 1u);
                if (!Existed) NtRegNotify::NotifyPathMutated(NtKeyPathStr, 0x1u);
                Logger::Log("  {GRN}VReg: created local key (no-tpm) %ls{RESET}\n", LocalRegPath.c_str());
                Logger::Log("  {YEL}Create key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
                return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
            }
        }
    }

    // Hermetic read-only probe: if the key already exists on the host and has no local VReg overrides yet,
    // open a READ-ONLY host handle and track its VReg overlay path for copy-on-write mutations.
    if (!LocalRegPath.empty() && !VirtualReg::IsKeyDeleted(LocalRegPath) &&
        !VRegHasValues(LocalRegPath) && !PreferLocalDirKey(ResolvedPath, LocalRegPath)) {
        UNICODE_STRING ResolvedUs = {};
        if (!FullPath.empty()) {
            ResolvedUs.Buffer = (PWSTR)FullPath.c_str();
            ResolvedUs.Length = (USHORT)(FullPath.size() * sizeof(wchar_t));
            ResolvedUs.MaximumLength = (USHORT)((FullPath.size() + 1) * sizeof(wchar_t));
            LocalOa.RootDirectory = nullptr;
            LocalOa.ObjectName = &ResolvedUs;
        }
        ACCESS_MASK ReadOnlyAccess = (DesiredAccess & ~(KEY_WRITE | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER | KEY_CREATE_SUB_KEY | KEY_SET_VALUE)) | KEY_READ;
        HANDLE OpenedHost = nullptr;
        NTSTATUS ProbeSt = __NtRoutine("NtOpenKey", &OpenedHost, ReadOnlyAccess, &LocalOa);
        if (ProbeSt == 0 && OpenedHost) {
            HandleManager::RegisterOwnedHostHandle(OpenedHost);
            VRegHandleManager::TrackHostHandlePath(OpenedHost, LocalRegPath);
            WriteKeyOut(OpenedHost, 2u); // REG_OPENED_EXISTING_KEY
            Logger::Log("  {YEL}Create key (read-only host + VReg COW): {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OpenedHost, NtKeyPathStr, 0);
        }
    }

    if (LocalRegPath.empty())
        return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC000003A); // STATUS_OBJECT_PATH_NOT_FOUND

    bool ExistedLocally = VirtualReg::KeyExistsLocally(LocalRegPath);
    std::error_code Ec;
    std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalRegPath), Ec);
    DeleteFileW(VirtualReg::ToLongFsPathW(LocalRegPath + L"\\.keydel").c_str());
    if (Ec) {
        Logger::Log("  {RED}VReg: failed creating directory %ls{RESET}\n", LocalRegPath.c_str());
        return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC0000001);
    }

    HANDLE OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
    WriteKeyOut(OutHandle, ExistedLocally ? 2u : 1u);
    if (!ExistedLocally) NtRegNotify::NotifyPathMutated(NtKeyPathStr, 0x1u);
    Logger::Log("  {GRN}VReg: created local key %ls (disp=%u){RESET}\n", LocalRegPath.c_str(), ExistedLocally ? 2u : 1u);
    Logger::Log("  {YEL}Create key: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
    return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
}

NTSTATUS h_ZwOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG OpenOptions) {
    if (!KeyHandle || !UcPtr(KeyHandle)) return (NTSTATUS)0xC000000DL;
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;

    std::wstring FullPath;
    NTSTATUS PathSt = ResolveRegPathChecked(ObjectAttributes, PathStr, FullPath);
    if (PathSt < 0) return PathSt;
    const wchar_t* ResolvedPath = FullPath.empty() ? PathStr : FullPath.c_str();

    auto CmPre = CmCallbackManager::NotifyPreCreateOrOpenKeyEx(false, ResolvedPath, DesiredAccess);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    if (UnicornThread::IsCurrentForceAborted()) return (NTSTATUS)0xC0000120L; // STATUS_CANCELLED
    std::wstring NtKeyPathStr = ResolvedPath ? std::wstring(ResolvedPath) : L"";

    auto WriteKeyHandle = [&](HANDLE Val) {
        UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)KeyHandle, &Val, sizeof(Val));
    };

    HANDLE OutHandle = nullptr;
    std::wstring PreCheckPath = ResolvedPath ? VirtualReg::NtRegPathToLocalW(ResolvedPath) : L"";
    if (ResolvedPath) {
        if (!PreCheckPath.empty() && VirtualReg::IsKeyDeleted(PreCheckPath)) {
            Logger::Log("  {YEL}Open key ex (deleted in VReg): {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0xC0000034u);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC0000034);
        }
        if (!PreCheckPath.empty() && PreferLocalDirKey(ResolvedPath, PreCheckPath)) {
            OutHandle = VRegHandleManager::AllocateHandle(PreCheckPath);
            WriteKeyHandle(OutHandle);
            Logger::Log("  {GRN}VReg: preferring local key with values %ls{RESET}\n", PreCheckPath.c_str());
            Logger::Log("  {YEL}Open key ex: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
        }
        if (KevlarGlobal::DisableTpm && IsTpmRegistryKeyPath(ResolvedPath)) {
            if (!PreCheckPath.empty() && VirtualReg::KeyExistsLocally(PreCheckPath)) {
                OutHandle = VRegHandleManager::AllocateHandle(PreCheckPath);
                WriteKeyHandle(OutHandle);
                Logger::Log("  {YEL}Open key ex: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0);
                return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, OutHandle, NtKeyPathStr, 0);
            }
            Logger::Log("  {YEL}Open key ex: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath, 0xC0000034u);
            return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, NtKeyPathStr, (NTSTATUS)0xC0000034);
        }
    }

    UNICODE_STRING ResolvedUs = {};
    if (!FullPath.empty()) {
        ResolvedUs.Buffer = (PWSTR)FullPath.c_str();
        ResolvedUs.Length = (USHORT)(FullPath.size() * sizeof(wchar_t));
        ResolvedUs.MaximumLength = (USHORT)((FullPath.size() + 1) * sizeof(wchar_t));
        LocalOa.RootDirectory = nullptr;
        LocalOa.ObjectName = &ResolvedUs;
    }

    ACCESS_MASK HostAccess = (DesiredAccess & ~(KEY_WRITE | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER | KEY_CREATE_SUB_KEY | KEY_SET_VALUE)) | KEY_READ;
    auto Ret = __NtRoutine("NtOpenKeyEx", &OutHandle, HostAccess, &LocalOa, OpenOptions);
    if (Ret == 0 && OutHandle) {
        HandleManager::RegisterOwnedHostHandle(OutHandle);
        if (!PreCheckPath.empty()) VRegHandleManager::TrackHostHandlePath(OutHandle, PreCheckPath);
    }

    if (Ret != 0 && ResolvedPath) {
        std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(ResolvedPath);
        if (!LocalRegPath.empty()) {
            if (VirtualReg::KeyExistsLocally(LocalRegPath)) {
                Logger::Log("  {GRN}VReg: found local key %ls{RESET}\n", LocalRegPath.c_str());
                OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                Ret = 0;
            } else if (Ret == (NTSTATUS)0xC0000034 && _wcsnicmp(ResolvedPath, L"\\Registry\\User\\", 15) == 0) {
                std::error_code Ec;
                std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalRegPath), Ec);
                if (!Ec) {
                    Logger::Log("  {GRN}VReg: auto-created User key %ls{RESET}\n", LocalRegPath.c_str());
                    OutHandle = VRegHandleManager::AllocateHandle(LocalRegPath);
                    Ret = 0;
                }
            }
        }
    }

    if (Ret >= 0) {
        WriteKeyHandle(OutHandle);
    }

    Logger::Log("  {YEL}Open key ex: {WHT}%ls {GRY}: {WHT}%08x{RESET}\n", ResolvedPath ? ResolvedPath : L"(null)", Ret);
    return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, (Ret >= 0) ? OutHandle : nullptr, NtKeyPathStr, Ret);
}

NTSTATUS h_ZwQueryKey(HANDLE KeyHandle, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength) {
    auto HostInfo = KeyInformation ? UcPtr(KeyInformation) : nullptr;
    auto HostResLen = ResultLength ? UcPtr(ResultLength) : nullptr;
    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    std::wstring RegPath = IsPureVReg ? VRegHandleManager::GetPath(KeyHandle) : VRegHandleManager::GetTrackedHostPath(KeyHandle);

    if (IsPureVReg || !RegPath.empty()) {
        if (!RegPath.empty() && VirtualReg::IsKeyDeleted(RegPath)) {
            return (NTSTATUS)0xC000017CL; // STATUS_KEY_DELETED
        }
        std::wstring CleanPath = RegPath;
        while (CleanPath.size() > 1 && (CleanPath.back() == L'\\' || CleanPath.back() == L'/')) {
            CleanPath.pop_back();
        }
        auto Pos = CleanPath.find_last_of(L"\\/");
        std::wstring KeyName = (Pos != std::wstring::npos) ? CleanPath.substr(Pos + 1) : CleanPath;
        ULONG NameBytes = (ULONG)(KeyName.size() * sizeof(wchar_t));
        std::wstring FullNtPath = VirtualReg::LocalRegPathToNtPath(CleanPath);

        if (KeyInformationClass == 0) { // KeyBasicInformation
            ULONG Required = 16u + NameBytes;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            WriteLe<ULONG>(Out + 12, static_cast<ULONG>(NameBytes));
            if (NameBytes > 0) memcpy(Out + 16, KeyName.c_str(), NameBytes);
            return 0;
        } else if (KeyInformationClass == 1) { // KeyNodeInformation
            ULONG Required = 24u + NameBytes;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            WriteLe<ULONG>(Out + 12, static_cast<ULONG>(0xFFFFFFFFu)); // ClassOffset
            WriteLe<ULONG>(Out + 16, static_cast<ULONG>(0));           // ClassLength
            WriteLe<ULONG>(Out + 20, static_cast<ULONG>(NameBytes));
            if (NameBytes > 0) memcpy(Out + 24, KeyName.c_str(), NameBytes);
            return 0;
        } else if (KeyInformationClass == 2 || KeyInformationClass == 4) { // KeyFullInformation (2) / KeyCachedInformation (4)
            ULONG Required = (KeyInformationClass == 2) ? 44u : 40u;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            memset(HostInfo, 0, Required);

            std::vector<std::wstring> SubKeys;
            std::vector<OverlayValueItem> Values;
            CollectOverlaySubKeys(KeyHandle, IsPureVReg, CleanPath, SubKeys);
            CollectOverlayValues(KeyHandle, IsPureVReg, CleanPath, Values);

            ULONG MaxNameBytes = 0, MaxValNameBytes = 0, MaxValDataBytes = 0;
            for (const auto& S : SubKeys) {
                ULONG Nb = (ULONG)(S.size() * sizeof(wchar_t));
                if (Nb > MaxNameBytes) MaxNameBytes = Nb;
            }
            for (const auto& V : Values) {
                ULONG Vnb = (ULONG)(V.Name.size() * sizeof(wchar_t));
                if (Vnb > MaxValNameBytes) MaxValNameBytes = Vnb;
                if ((ULONG)V.Data.size() > MaxValDataBytes) MaxValDataBytes = (ULONG)V.Data.size();
            }

            BYTE* Out = (BYTE*)HostInfo;
            if (KeyInformationClass == 2) {
                WriteLe<ULONG>(Out + 0x0C, static_cast<ULONG>(0xFFFFFFFFu));          // ClassOffset
                WriteLe<ULONG>(Out + 0x10, static_cast<ULONG>(0));                    // ClassLength
                WriteLe<ULONG>(Out + 0x14, static_cast<ULONG>((ULONG)SubKeys.size()));// SubKeys
                WriteLe<ULONG>(Out + 0x18, static_cast<ULONG>(MaxNameBytes));         // MaxNameLen
                WriteLe<ULONG>(Out + 0x1C, static_cast<ULONG>(0));                    // MaxClassLen
                WriteLe<ULONG>(Out + 0x20, static_cast<ULONG>((ULONG)Values.size())); // Values
                WriteLe<ULONG>(Out + 0x24, static_cast<ULONG>(MaxValNameBytes));      // MaxValueNameLen
                WriteLe<ULONG>(Out + 0x28, static_cast<ULONG>(MaxValDataBytes));      // MaxValueDataLen
            } else {
                WriteLe<ULONG>(Out + 0x0C, static_cast<ULONG>((ULONG)SubKeys.size()));
                WriteLe<ULONG>(Out + 0x10, static_cast<ULONG>(MaxNameBytes));
                WriteLe<ULONG>(Out + 0x14, static_cast<ULONG>((ULONG)Values.size()));
                WriteLe<ULONG>(Out + 0x18, static_cast<ULONG>(MaxValNameBytes));
                WriteLe<ULONG>(Out + 0x1C, static_cast<ULONG>(MaxValDataBytes));
                WriteLe<ULONG>(Out + 0x24, static_cast<ULONG>(NameBytes));
            }
            return 0;
        } else if (KeyInformationClass == 3) { // KeyNameInformation
            ULONG FullNameBytes = (ULONG)(FullNtPath.size() * sizeof(wchar_t));
            ULONG Required = 4u + FullNameBytes;
            if (HostResLen) *HostResLen = Required;
            if (Length < Required) return (NTSTATUS)0xC0000023L;
            if (!HostInfo) return (NTSTATUS)0xC0000005L;
            BYTE* Out = (BYTE*)HostInfo;
            memset(Out, 0, Required);
            WriteLe<ULONG>(Out + 0, static_cast<ULONG>(FullNameBytes));
            if (FullNameBytes > 0) memcpy(Out + 4, FullNtPath.c_str(), FullNameBytes);
            return 0;
        }
        if (HostResLen) *HostResLen = 0;
        return (NTSTATUS)0xC000000DL;
    }

    auto Ret = __NtRoutine("NtQueryKey", KeyHandle, KeyInformationClass, HostInfo, Length, HostResLen);
    Logger::Log("{GRY}\tZwQueryKey: class=%d len=%d ret=0x%08x{RESET}\n", KeyInformationClass, Length, Ret);
    return Ret;
}
