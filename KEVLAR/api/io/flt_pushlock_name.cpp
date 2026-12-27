#include "flt_pushlock_name.h"
#include "flt_internal.h"
#include "api/ex/ex_sync.h"
#include "api/ke/ke_sync.h"
#include "api/ob/ob_directory.h"
#include "host/providers/provider.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

using FltDetail::FltCallbackDataRaw;
using FltDetail::FltFileNameInformationRaw;
using FltDetail::FltIoParameterBlockRaw;
using FltDetail::kStatusInsufficientResources;

static_assert(sizeof(FltFileNameInformationRaw) == 0x78, "FLT_FILE_NAME_INFORMATION size mismatch");
static_assert(offsetof(FltFileNameInformationRaw, Size) == 0x00, "FLT_FILE_NAME_INFORMATION.Size offset");
static_assert(offsetof(FltFileNameInformationRaw, NamesParsed) == 0x02, "FLT_FILE_NAME_INFORMATION.NamesParsed offset");
static_assert(offsetof(FltFileNameInformationRaw, Format) == 0x04, "FLT_FILE_NAME_INFORMATION.Format offset");
static_assert(offsetof(FltFileNameInformationRaw, Name) == 0x08, "FLT_FILE_NAME_INFORMATION.Name offset");
static_assert(offsetof(FltFileNameInformationRaw, Volume) == 0x18, "FLT_FILE_NAME_INFORMATION.Volume offset");
static_assert(offsetof(FltFileNameInformationRaw, Share) == 0x28, "FLT_FILE_NAME_INFORMATION.Share offset");
static_assert(offsetof(FltFileNameInformationRaw, Extension) == 0x38, "FLT_FILE_NAME_INFORMATION.Extension offset");
static_assert(offsetof(FltFileNameInformationRaw, Stream) == 0x48, "FLT_FILE_NAME_INFORMATION.Stream offset");
static_assert(offsetof(FltFileNameInformationRaw, FinalComponent) == 0x58, "FLT_FILE_NAME_INFORMATION.FinalComponent offset");
static_assert(offsetof(FltFileNameInformationRaw, ParentDir) == 0x68, "FLT_FILE_NAME_INFORMATION.ParentDir offset");

constexpr size_t kMaxFltFileNameBytes = 0xFFFCu;
constexpr uint16_t kFltFileNameParsedAll = 0x000Fu;
constexpr uint32_t kDoDeviceInitializing = 0x00000080u;
constexpr uint32_t kMinFsFilterCallbacksSize = 0x68u;
constexpr uint32_t kMaxFsFilterCallbacksSize = 0x100u;
constexpr size_t kMaxFsFilterCallbacks = 256u;
constexpr size_t kMaxRegisteredFileSystems = 256u;
constexpr size_t kMaxUncProviders = 256u;
constexpr size_t kMaxMupRegistrations = 64u;
constexpr uint64_t kUncHandleBase = 0x4D55500000000001ULL;

struct FltFileNameEntry {
    uint64_t InfoUc = 0;
    int32_t RefCount = 1;
    std::wstring FullName;
    uint32_t Format = 0;
};

struct UncProviderEntry {
    uint64_t Handle = 0;
    uint64_t DeviceObjectUc = 0;
    uint32_t Flags = 0;
    std::wstring RedirDevName;
};

// Two independent leaf mutexes: never nested, never held across AllocatePool*/FreePool,
// PoolLock, EngineLock, ReadGuestBytes/WriteGuestBytes, or h_KeLeaveCriticalRegion.
std::mutex gFltNameMu;
std::unordered_map<uint64_t, FltFileNameEntry> gFltFileNames;

std::mutex gFsFilterMu;
std::unordered_set<uint64_t> gRegisteredFileSystems;
std::unordered_map<uint64_t, std::vector<uint8_t>> gFsFilterCallbacks;
std::unordered_map<uint64_t, UncProviderEntry> gUncProviders;
std::unordered_set<uint64_t> gMupRegistrations;
uint64_t gNextUncHandle = kUncHandleBase;

template <typename F>
void RegisterFltTypedExport(const char* Name, F Fn) {
    if (!Name || !Fn) return;
    using D = std::decay_t<F>;
    constexpr uint8_t Width = Provider::Detail::FnReturnWidth<D>::value;
    PVOID Raw = (PVOID)Fn;
    std::string Prefixed = std::string("fltmgr.sys!") + Name;
    std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
    Provider::function_providers.insert({ Name, Raw });
    Provider::function_providers.insert({ Prefixed, Raw });
    Provider::hook_return_widths[Raw] = Width;
}

bool EqualsIgnoreCase(std::wstring_view A, std::wstring_view B) {
    if (A.size() != B.size()) return false;
    for (size_t I = 0; I < A.size(); ++I) {
        if (std::towlower(A[I]) != std::towlower(B[I])) return false;
    }
    return true;
}

bool IsUncRedirectorVolume(std::wstring_view Vol) {
    return EqualsIgnoreCase(Vol, L"\\Device\\Mup") ||
           EqualsIgnoreCase(Vol, L"\\Device\\LanmanRedirector") ||
           EqualsIgnoreCase(Vol, L"\\Device\\WebDavRedirector");
}

bool IsMappedPushLock(volatile uint64_t* PushLock) {
    const uint64_t Va = reinterpret_cast<uint64_t>(PushLock);
    if (!Va || (Va & 7ULL) != 0ULL) return false;
    return UnicornMem::ResolveGuestToHost(Va) != nullptr;
}

// ===== Group 1: FltMgr PushLocks =====

void h_FltInitializePushLock(volatile uint64_t* PushLock) {
    if (!IsMappedPushLock(PushLock)) return;
    h_ExInitializePushLock(PushLock);
}

void h_FltDeletePushLock(volatile uint64_t* PushLock) {
    if (!IsMappedPushLock(PushLock)) return;
    h_ExInitializePushLock(PushLock);
}

void h_FltAcquirePushLockExclusive(volatile uint64_t* PushLock) {
    if (!IsMappedPushLock(PushLock)) return;
    h_KeEnterCriticalRegion();
    if (!ExAcquirePushLockExclusiveBlocking(PushLock)) {
        h_KeLeaveCriticalRegion();
    }
}

void h_FltAcquirePushLockExclusiveEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_FltAcquirePushLockExclusive(PushLock);
}

void h_FltAcquirePushLockShared(volatile uint64_t* PushLock) {
    if (!IsMappedPushLock(PushLock)) return;
    h_KeEnterCriticalRegion();
    if (!ExAcquirePushLockSharedBlocking(PushLock)) {
        h_KeLeaveCriticalRegion();
    }
}

void h_FltAcquirePushLockSharedEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_FltAcquirePushLockShared(PushLock);
}

void h_FltReleasePushLock(volatile uint64_t* PushLock) {
    if (!IsMappedPushLock(PushLock)) return;
    h_ExfReleasePushLock(PushLock);
    h_KeLeaveCriticalRegion();
}

void h_FltReleasePushLockEx(volatile uint64_t* PushLock, uint32_t Flags) {
    (void)Flags;
    h_FltReleasePushLock(PushLock);
}

// ===== Group 2: FltMgr File Name Information =====

NTSTATUS AllocateParsedFileNameInfo(
    uc_engine* Uc, const std::wstring& FullName, uint32_t Format, uint64_t* OutInfoUc)
{
    if (OutInfoUc) *OutInfoUc = 0;
    if (!Uc || !OutInfoUc) return STATUS_INVALID_PARAMETER;
    if (FullName.size() > (kMaxFltFileNameBytes / sizeof(wchar_t))) {
        return kStatusInsufficientResources;
    }
    const size_t StrBytes = FullName.size() * sizeof(wchar_t);
    if (StrBytes > kMaxFltFileNameBytes) {
        return kStatusInsufficientResources;
    }
    const size_t Total = sizeof(FltFileNameInformationRaw) + StrBytes + sizeof(wchar_t) + 0x10u;
    uint64_t InfoUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'nFlF');
    if (!InfoUc) {
        return kStatusInsufficientResources;
    }

    std::vector<uint8_t> Buf(Total, 0);
    auto* Info = reinterpret_cast<FltFileNameInformationRaw*>(Buf.data());
    Info->Size = static_cast<uint16_t>(sizeof(FltFileNameInformationRaw));
    Info->NamesParsed = 0; // Populated by FltParseFileNameInformation.
    Info->Format = Format;
    const uint64_t StrUc = InfoUc + sizeof(FltFileNameInformationRaw);
    if (StrBytes > 0) {
        memcpy(Buf.data() + sizeof(FltFileNameInformationRaw), FullName.data(), StrBytes);
    }
    Info->Name.Length = static_cast<USHORT>(StrBytes);
    Info->Name.MaximumLength = static_cast<USHORT>(StrBytes + sizeof(wchar_t));
    Info->Name.Buffer = reinterpret_cast<PWSTR>(StrUc);

    if (!UnicornMem::WriteGuestBytes(Uc, InfoUc, Buf.data(), Total)) {
        FltDetail::SafeFreePool(Uc, InfoUc);
        return kStatusInsufficientResources;
    }

    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        gFltFileNames[InfoUc] = FltFileNameEntry{ InfoUc, 1, FullName, Format };
    }
    *OutInfoUc = InfoUc;
    return STATUS_SUCCESS;
}

void ParseFileNameIntoStruct(FltFileNameInformationRaw& Info, std::wstring_view Sv) {
    Info.Volume = {};
    Info.Share = {};
    Info.Extension = {};
    Info.Stream = {};
    Info.FinalComponent = {};
    Info.ParentDir = {};
    Info.NamesParsed = 0;

    const uint64_t BaseUc = reinterpret_cast<uint64_t>(Info.Name.Buffer);
    auto SetSlice = [&](UNICODE_STRING& Us, size_t Start, size_t Len) {
        Us.Length = static_cast<USHORT>(Len * sizeof(wchar_t));
        Us.MaximumLength = Us.Length;
        Us.Buffer = (Len > 0) ? reinterpret_cast<PWSTR>(BaseUc + Start * sizeof(wchar_t)) : nullptr;
    };

    size_t VolLen = 0;
    if (Sv.size() >= 8 && EqualsIgnoreCase(Sv.substr(0, 8), L"\\Device\\")) {
        size_t NextSlash = Sv.find(L'\\', 8);
        VolLen = (NextSlash == std::wstring_view::npos) ? Sv.size() : NextSlash;
        SetSlice(Info.Volume, 0, VolLen);
    }

    size_t PathStart = VolLen;
    if (VolLen > 0 && IsUncRedirectorVolume(Sv.substr(0, VolLen)) && VolLen < Sv.size() && Sv[VolLen] == L'\\') {
        size_t Slash2 = Sv.find(L'\\', VolLen + 1);
        if (Slash2 != std::wstring_view::npos && Slash2 > VolLen + 1) {
            size_t Slash3 = Sv.find(L'\\', Slash2 + 1);
            size_t ShareEnd = (Slash3 == std::wstring_view::npos) ? Sv.size() : Slash3;
            if (ShareEnd > Slash2 + 1) {
                SetSlice(Info.Share, VolLen, ShareEnd - VolLen);
                PathStart = ShareEnd;
            }
        }
    }

    size_t LastSlash = Sv.rfind(L'\\');
    if (LastSlash != std::wstring_view::npos && LastSlash >= PathStart) {
        SetSlice(Info.ParentDir, PathStart, (LastSlash + 1) - PathStart);
        size_t FinalStart = LastSlash + 1;
        size_t FinalLen = Sv.size() - FinalStart;
        SetSlice(Info.FinalComponent, FinalStart, FinalLen);

        std::wstring_view Final = Sv.substr(FinalStart, FinalLen);
        size_t Colon = Final.find(L':');
        std::wstring_view BasePart = (Colon == std::wstring_view::npos) ? Final : Final.substr(0, Colon);
        if (Colon != std::wstring_view::npos) {
            SetSlice(Info.Stream, FinalStart + Colon, Final.size() - Colon);
        }
        size_t Dot = BasePart.rfind(L'.');
        // Exclude leading dot-files (Dot == 0) and trailing dots.
        if (Dot != std::wstring_view::npos && Dot > 0 && Dot + 1 < BasePart.size()) {
            SetSlice(Info.Extension, FinalStart + Dot + 1, BasePart.size() - Dot - 1);
        }
    }

    Info.NamesParsed = kFltFileNameParsedAll;
}

NTSTATUS h_FltGetFileNameInformationUnsafe(
    PVOID FileObject, PVOID Instance, uint32_t NameOptions, PVOID* FileNameInformation)
{
    (void)Instance;
    if (!FileNameInformation) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    const uint64_t Zero = 0;
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileNameInformation, &Zero, sizeof(Zero))) {
        return STATUS_INVALID_PARAMETER;
    }

    std::wstring NtPath, DosPath;
    if (FileObject) {
        if (!ObjectDirectoryManager::LookupNamedObjectPath((uint64_t)FileObject, NtPath, DosPath)) {
            _FILE_OBJECT Fo{};
            if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)FileObject, &Fo, sizeof(Fo)) &&
                Fo.FileName.Buffer && Fo.FileName.Length >= sizeof(wchar_t)) {
                const size_t Chars = Fo.FileName.Length / sizeof(wchar_t);
                if ((Fo.FileName.Length & 1u) == 0 && Fo.FileName.Length <= kMaxFltFileNameBytes) {
                    NtPath.assign(Chars, L'\0');
                    if (!UnicornMem::ReadGuestBytes(
                            Uc, (uint64_t)Fo.FileName.Buffer, NtPath.data(), Chars * sizeof(wchar_t))) {
                        NtPath.clear();
                    }
                } else if (Fo.FileName.Length > kMaxFltFileNameBytes) {
                    return kStatusInsufficientResources;
                }
            }
        }
    }

    if (NtPath.empty()) {
        NtPath = L"\\Device\\HarddiskVolume3\\unknown.dat";
    }

    uint64_t InfoUc = 0;
    NTSTATUS St = AllocateParsedFileNameInfo(Uc, NtPath, NameOptions & 0xFFu, &InfoUc);
    if (St < 0) return St;

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileNameInformation, &InfoUc, sizeof(InfoUc))) {
        {
            std::lock_guard<std::mutex> Guard(gFltNameMu);
            gFltFileNames.erase(InfoUc);
        }
        FltDetail::SafeFreePool(Uc, InfoUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_FltGetFileNameInformation(PVOID CallbackData, uint32_t NameOptions, PVOID* FileNameInformation) {
    if (!CallbackData || !FileNameInformation) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    FltCallbackDataRaw Cbd{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)CallbackData, &Cbd, sizeof(Cbd)) || !Cbd.Iopb) {
        return STATUS_INVALID_PARAMETER;
    }
    FltIoParameterBlockRaw Iopb{};
    if (!UnicornMem::ReadGuestBytes(Uc, Cbd.Iopb, &Iopb, sizeof(Iopb))) {
        return STATUS_INVALID_PARAMETER;
    }
    return h_FltGetFileNameInformationUnsafe(
        (PVOID)Iopb.TargetFileObject, (PVOID)Iopb.TargetInstance, NameOptions, FileNameInformation);
}

NTSTATUS h_FltParseFileNameInformation(PVOID FileNameInformation) {
    if (!FileNameInformation) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    FltFileNameInformationRaw Info{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)FileNameInformation, &Info, sizeof(Info))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!Info.Name.Buffer || Info.Name.Length < sizeof(wchar_t) || (Info.Name.Length & 1u) != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Info.Name.Length > kMaxFltFileNameBytes) {
        return kStatusInsufficientResources;
    }

    const size_t TotalChars = Info.Name.Length / sizeof(wchar_t);
    std::wstring NameBuf(TotalChars, L'\0');
    if (!UnicornMem::ReadGuestBytes(
            Uc, (uint64_t)Info.Name.Buffer, NameBuf.data(), TotalChars * sizeof(wchar_t))) {
        return STATUS_INVALID_PARAMETER;
    }

    ParseFileNameIntoStruct(Info, NameBuf);
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileNameInformation, &Info, sizeof(Info))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

void h_FltReferenceFileNameInformation(PVOID FileNameInformation) {
    if (!FileNameInformation) return;
    std::lock_guard<std::mutex> Guard(gFltNameMu);
    if (auto It = gFltFileNames.find((uint64_t)FileNameInformation); It != gFltFileNames.end()) {
        It->second.RefCount++;
    }
}

void h_FltReleaseFileNameInformation(PVOID FileNameInformation) {
    const uint64_t InfoUc = (uint64_t)FileNameInformation;
    if (!InfoUc) return;
    bool FreeIt = false;
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        auto It = gFltFileNames.find(InfoUc);
        if (It != gFltFileNames.end()) {
            It->second.RefCount--;
            if (It->second.RefCount <= 0) {
                gFltFileNames.erase(It);
                FreeIt = true;
            }
        }
    }
    if (FreeIt) {
        FltDetail::SafeFreePool(FltDetail::CurrentUc(), InfoUc);
    }
}

// ===== Group 3: Legacy FS Filter & UNC/MUP =====

void h_IoRegisterFileSystem(PVOID DeviceObject) {
    if (!DeviceObject) return;
    auto* Uc = FltDetail::CurrentUc();
    const uint64_t DevUc = (uint64_t)DeviceObject;
    const uint64_t FlagsAddr = DevUc + offsetof(_DEVICE_OBJECT, Flags);
    uint32_t Flags = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, FlagsAddr, &Flags, sizeof(Flags))) {
        return;
    }
    Flags &= ~kDoDeviceInitializing;
    UnicornMem::WriteGuestBytes(Uc, FlagsAddr, &Flags, sizeof(Flags));

    std::lock_guard<std::mutex> Guard(gFsFilterMu);
    if (gRegisteredFileSystems.find(DevUc) == gRegisteredFileSystems.end() &&
        gRegisteredFileSystems.size() < kMaxRegisteredFileSystems) {
        gRegisteredFileSystems.insert(DevUc);
    }
}

void h_IoUnregisterFileSystem(PVOID DeviceObject) {
    if (!DeviceObject) return;
    std::lock_guard<std::mutex> Guard(gFsFilterMu);
    gRegisteredFileSystems.erase((uint64_t)DeviceObject);
}

NTSTATUS h_FsRtlRegisterFileSystemFilterCallbacks(PVOID FilterDriverObject, PVOID Callbacks) {
    if (!FilterDriverObject || !Callbacks) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    uint32_t SizeOfCallbacks = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Callbacks, &SizeOfCallbacks, sizeof(SizeOfCallbacks))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (SizeOfCallbacks < kMinFsFilterCallbacksSize || SizeOfCallbacks > kMaxFsFilterCallbacksSize) {
        return STATUS_INVALID_PARAMETER;
    }
    std::vector<uint8_t> Copy(SizeOfCallbacks, 0);
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Callbacks, Copy.data(), SizeOfCallbacks)) {
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t Key = (uint64_t)FilterDriverObject;
    std::lock_guard<std::mutex> Guard(gFsFilterMu);
    if (gFsFilterCallbacks.find(Key) == gFsFilterCallbacks.end() &&
        gFsFilterCallbacks.size() >= kMaxFsFilterCallbacks) {
        return kStatusInsufficientResources;
    }
    gFsFilterCallbacks[Key] = std::move(Copy);
    return STATUS_SUCCESS;
}

NTSTATUS h_FsRtlRegisterUncProviderEx(
    PVOID* MupHandle, PVOID RedirDevName, PVOID DeviceObject, uint32_t Flags)
{
    if (!MupHandle || !RedirDevName || !DeviceObject) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    std::wstring DevName;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)RedirDevName, DevName, 0x7FFEu)) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> Guard(gFsFilterMu);
        if (gUncProviders.size() >= kMaxUncProviders) {
            return kStatusInsufficientResources;
        }
        Handle = gNextUncHandle++;
        gUncProviders[Handle] = UncProviderEntry{ Handle, (uint64_t)DeviceObject, Flags, std::move(DevName) };
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)MupHandle, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> Guard(gFsFilterMu);
        gUncProviders.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

void h_FsRtlDeregisterUncProvider(PVOID Handle) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Guard(gFsFilterMu);
    gUncProviders.erase((uint64_t)Handle);
}

NTSTATUS h_FsRtlRegisterMupCalls(PVOID MupCalls) {
    if (!MupCalls) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    uint8_t Header[8] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)MupCalls, Header, sizeof(Header))) {
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t Key = (uint64_t)MupCalls;
    std::lock_guard<std::mutex> Guard(gFsFilterMu);
    if (gMupRegistrations.find(Key) != gMupRegistrations.end()) {
        return STATUS_SUCCESS;
    }
    if (gMupRegistrations.size() >= kMaxMupRegistrations) {
        return kStatusInsufficientResources;
    }
    gMupRegistrations.insert(Key);
    return STATUS_SUCCESS;
}

} // namespace

namespace FltPushLockName {

void RegisterExports() {
    // Group 1: FltMgr PushLocks (bare + fltmgr.sys!, void retWidth=0)
    RegisterFltTypedExport("FltInitializePushLock", h_FltInitializePushLock);
    RegisterFltTypedExport("FltDeletePushLock", h_FltDeletePushLock);
    RegisterFltTypedExport("FltAcquirePushLockExclusive", h_FltAcquirePushLockExclusive);
    RegisterFltTypedExport("FltAcquirePushLockExclusiveEx", h_FltAcquirePushLockExclusiveEx);
    RegisterFltTypedExport("FltAcquirePushLockShared", h_FltAcquirePushLockShared);
    RegisterFltTypedExport("FltAcquirePushLockSharedEx", h_FltAcquirePushLockSharedEx);
    RegisterFltTypedExport("FltReleasePushLock", h_FltReleasePushLock);
    RegisterFltTypedExport("FltReleasePushLockEx", h_FltReleasePushLockEx);

    // Group 2: FltMgr File Name Information (bare + fltmgr.sys!, typed retWidth)
    RegisterFltTypedExport("FltGetFileNameInformation", h_FltGetFileNameInformation);
    RegisterFltTypedExport("FltGetFileNameInformationUnsafe", h_FltGetFileNameInformationUnsafe);
    RegisterFltTypedExport("FltParseFileNameInformation", h_FltParseFileNameInformation);
    RegisterFltTypedExport("FltReferenceFileNameInformation", h_FltReferenceFileNameInformation);
    RegisterFltTypedExport("FltReleaseFileNameInformation", h_FltReleaseFileNameInformation);

    // Group 3: Legacy FS Filter & UNC/MUP (bare ntoskrnl.exe, typed retWidth)
    Provider::AddFuncImpl("IoRegisterFileSystem", h_IoRegisterFileSystem);
    Provider::AddFuncImpl("IoUnregisterFileSystem", h_IoUnregisterFileSystem);
    Provider::AddFuncImpl("FsRtlRegisterFileSystemFilterCallbacks", h_FsRtlRegisterFileSystemFilterCallbacks);
    Provider::AddFuncImpl("FsRtlRegisterUncProviderEx", h_FsRtlRegisterUncProviderEx);
    Provider::AddFuncImpl("FsRtlDeregisterUncProvider", h_FsRtlDeregisterUncProvider);
    Provider::AddFuncImpl("FsRtlRegisterMupCalls", h_FsRtlRegisterMupCalls);
}

void ResetAll() {
    auto* Uc = FltDetail::CurrentUc();
    std::vector<uint64_t> NamePools;
    {
        std::lock_guard<std::mutex> Guard(gFltNameMu);
        NamePools.reserve(gFltFileNames.size());
        for (const auto& [InfoUc, _] : gFltFileNames) {
            NamePools.push_back(InfoUc);
        }
        gFltFileNames.clear();
    }
    for (uint64_t InfoUc : NamePools) {
        FltDetail::SafeFreePool(Uc, InfoUc);
    }
    {
        std::lock_guard<std::mutex> Guard(gFsFilterMu);
        gRegisteredFileSystems.clear();
        gFsFilterCallbacks.clear();
        gUncProviders.clear();
        gMupRegistrations.clear();
        gNextUncHandle = kUncHandleBase;
    }
}

} // namespace FltPushLockName
