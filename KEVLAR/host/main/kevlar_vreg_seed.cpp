#include "host/main/kevlar_vreg_seed.h"

#include <windows.h>
#include <cwctype>
#include <filesystem>

#include <Logger/Logger.h>
#include <PEMapper/pefile.h>

#include "api/tbs/tbs_tpm.h"
#include "core/loader/environment.h"
#include "core/loader/kernel_structs.h"
#include "core/memory/unicorn_memory.h"
#include "core/registry/virtual_fs.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

namespace KevlarHost {

namespace {

std::wstring SafeMbToWide(const std::string& In, const wchar_t* Fallback) {
    if (In.empty())
        return Fallback;
    UINT Cp = CP_UTF8;
    int Need = MultiByteToWideChar(Cp, MB_ERR_INVALID_CHARS, In.c_str(), -1, nullptr, 0);
    if (Need <= 1) {
        Cp = CP_ACP;
        Need = MultiByteToWideChar(Cp, 0, In.c_str(), -1, nullptr, 0);
    }
    if (Need <= 1)
        return Fallback;
    std::wstring Out((size_t)(Need - 1), L'\0');
    MultiByteToWideChar(Cp, 0, In.c_str(), -1, &Out[0], Need);
    return Out;
}

std::wstring Utf8ToWideFallback(const std::string& S, const wchar_t* Fallback) {
    if (S.empty()) return Fallback;
    int Need = MultiByteToWideChar(CP_UTF8, 0, S.c_str(), -1, nullptr, 0);
    if (Need <= 1) return Fallback;
    std::wstring Out((size_t)(Need - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, S.c_str(), -1, &Out[0], Need);
    return Out;
}

} // namespace

void PopulateDriverLayoutSpans(PEFile* MainModule) {
    auto& Spans = KevlarGlobal::LayoutSpans;
    Spans.ImageEndRva = MainModule->GetVirtualSize() ? MainModule->GetVirtualSize() : 0x3000000ULL;
    if (auto ItText = MainModule->sections.find(".text"); ItText != MainModule->sections.end()) {
        Spans.TextStartRva = ItText->second.virtual_address;
        Spans.TextEndRva = ItText->second.virtual_address + ((ItText->second.virtual_size + 0xFFFULL) & ~0xFFFULL);
    }
    if (auto ItData = MainModule->sections.find(".data"); ItData != MainModule->sections.end()) {
        Spans.DataStartRva = ItData->second.virtual_address;
        Spans.DataEndRva = ItData->second.virtual_address + ((ItData->second.virtual_size + 0xFFFULL) & ~0xFFFULL);
    }
    for (const auto& [SecName, Sec] : MainModule->sections) {
        if (SecName != ".text" && (Sec.characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            uint64_t SecEnd = Sec.virtual_address + ((Sec.virtual_size + 0xFFFULL) & ~0xFFFULL);
            if (Spans.ExtCodeStartRva == 0 || Sec.virtual_address < Spans.ExtCodeStartRva) Spans.ExtCodeStartRva = Sec.virtual_address;
            if (SecEnd > Spans.ExtCodeEndRva) Spans.ExtCodeEndRva = SecEnd;
        }
    }
    uint8_t* MainBase = (uint8_t*)MainModule->GetMappedImageBase();
    if (MainBase) {
        auto Dos = (PIMAGE_DOS_HEADER)MainBase;
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE) {
            auto Nt = (PIMAGE_NT_HEADERS)(MainBase + Dos->e_lfanew);
            const auto& IatDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
            if (IatDir.VirtualAddress && IatDir.Size) {
                Spans.IatStartRva = IatDir.VirtualAddress;
                Spans.IatEndRva = (uint64_t)IatDir.VirtualAddress + IatDir.Size;
            }
        }
    }
    if (PEFile* NtosMod = PEFile::FindModule("ntoskrnl.exe")) {
        if (auto ItRdata = NtosMod->sections.find(".rdata"); ItRdata != NtosMod->sections.end()) {
            Spans.NtosRdataEndRva = ItRdata->second.virtual_address + ItRdata->second.virtual_size;
        }
        if (auto ItPdata = NtosMod->sections.find(".pdata"); ItPdata != NtosMod->sections.end()) {
            Spans.NtosPdataEndRva = ItPdata->second.virtual_address + ItPdata->second.virtual_size;
        }
    }
}

void BuildDriverIdentity(const std::string& DriverPath, std::string& OutBaseNameStr, std::wstring& OutWideSvc) {
    auto Slash = DriverPath.find_last_of("\\/");
    OutBaseNameStr = (Slash != std::string::npos) ? DriverPath.substr(Slash + 1) : DriverPath;

    DriverBaseName = SafeMbToWide(OutBaseNameStr, L"driver.sys");
    DriverFullPath = L"\\SystemRoot\\system32\\drivers\\" + DriverBaseName;

    std::string SvcName = OutBaseNameStr;
    auto Dot = SvcName.find_last_of('.');
    if (Dot != std::string::npos && Dot > 0)
        SvcName = SvcName.substr(0, Dot);

    static std::wstring WDriverName;
    static std::wstring WRegistryBuffer;
    OutWideSvc = SafeMbToWide(SvcName, L"driver");

    WDriverName = L"\\Driver\\" + OutWideSvc;
    WRegistryBuffer = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\" + OutWideSvc;
    DriverName = WDriverName.c_str();
    RegistryBuffer = WRegistryBuffer.c_str();
}

void InitializeVirtualFsAndSeedRegistry(const std::string& BaseNameStr, const std::wstring& WideSvc) {
    VirtualFs::Initialize(KevlarGlobal::GetOutDir(), BaseNameStr);

    auto SeedServiceRegistry = [&](const std::wstring& RootName, const std::wstring& SvcKeyName) {
        std::wstring SvcRegPath = VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\SYSTEM\\" + RootName + L"\\Services\\" + SvcKeyName;
        if (!VirtualReg::KeyExistsLocally(SvcRegPath)) {
            std::wstring ImagePath = L"\\SystemRoot\\system32\\drivers\\" + DriverBaseName;
            VirtualReg::WriteValueToFile(SvcRegPath, L"ImagePath", 2, ImagePath.c_str(), (ULONG)((ImagePath.size() + 1) * sizeof(wchar_t)));

            uint32_t StartType = 0;
            VirtualReg::WriteValueToFile(SvcRegPath, L"Start", 4, &StartType, sizeof(StartType));

            uint32_t SvcType = 1;
            VirtualReg::WriteValueToFile(SvcRegPath, L"Type", 4, &SvcType, sizeof(SvcType));

            uint32_t ErrorControl = 1;
            VirtualReg::WriteValueToFile(SvcRegPath, L"ErrorControl", 4, &ErrorControl, sizeof(ErrorControl));

            VirtualReg::WriteValueToFile(SvcRegPath, L"DisplayName", 1, SvcKeyName.c_str(), (ULONG)((SvcKeyName.size() + 1) * sizeof(wchar_t)));
        }

        std::wstring InstancesPath = SvcRegPath + L"\\Instances";
        if (!VirtualReg::KeyExistsLocally(InstancesPath)) {
            VirtualReg::WriteValueToFile(InstancesPath, L"DefaultInstance", 1, SvcKeyName.c_str(), (ULONG)((SvcKeyName.size() + 1) * sizeof(wchar_t)));
        }

        std::wstring InstEntryPath = InstancesPath + L"\\" + SvcKeyName;
        if (!VirtualReg::KeyExistsLocally(InstEntryPath)) {
            const wchar_t* Altitude = L"328810";
            VirtualReg::WriteValueToFile(InstEntryPath, L"Altitude", 1, Altitude, (ULONG)((wcslen(Altitude) + 1) * sizeof(wchar_t)));
            uint32_t Flags = 0;
            VirtualReg::WriteValueToFile(InstEntryPath, L"Flags", 4, &Flags, sizeof(Flags));
        }
    };

    SeedServiceRegistry(L"ControlSet001", WideSvc);
    SeedServiceRegistry(L"CurrentControlSet", WideSvc);

    std::wstring SwRegPath = VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Wow6432Node\\" + WideSvc;
    std::error_code RegEc;
    std::filesystem::create_directories(std::filesystem::path(SwRegPath), RegEc);

    if (!KevlarGlobal::LoadSnapshotDir.empty())
        return;

    std::error_code CiEc;
    std::filesystem::remove(VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CI\\DebugFlags.regval", CiEc);
    std::filesystem::remove(VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Control\\CI\\DebugFlags.regval", CiEc);

    const auto ActiveProf = KevlarTelemetry::GetProfileSnapshot();
    const bool IsPhysicalProfile = ActiveProf.Loaded &&
        !(ActiveProf.HypervisorPresent && ActiveProf.HypervisorVendor != "Microsoft Hv");
    if (!IsPhysicalProfile)
        return;

    std::wstring WManuf = Utf8ToWideFallback(ActiveProf.SmbiosManufacturer, L"Generic Manufacturer");
    std::wstring WProd = Utf8ToWideFallback(ActiveProf.SmbiosProduct, L"Generic System");
    std::wstring WBiosVendor = Utf8ToWideFallback(ActiveProf.BiosVendor, L"Generic UEFI BIOS");
    std::wstring WBiosVersion = Utf8ToWideFallback(ActiveProf.BiosVersion, L"1.00");

    auto SeedBiosSystemInfo = [&](const std::wstring& SubPath) {
        std::wstring KeyPath = VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\" + SubPath;
        VirtualReg::WriteValueToFile(KeyPath, L"SystemManufacturer", 1, WManuf.c_str(), (ULONG)((WManuf.size() + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(KeyPath, L"BaseBoardManufacturer", 1, WManuf.c_str(), (ULONG)((WManuf.size() + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(KeyPath, L"SystemProductName", 1, WProd.c_str(), (ULONG)((WProd.size() + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(KeyPath, L"BaseBoardProduct", 1, WProd.c_str(), (ULONG)((WProd.size() + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(KeyPath, L"BIOSVendor", 1, WBiosVendor.c_str(), (ULONG)((WBiosVendor.size() + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(KeyPath, L"BIOSVersion", 1, WBiosVersion.c_str(), (ULONG)((WBiosVersion.size() + 1) * sizeof(wchar_t)));
    };
    SeedBiosSystemInfo(L"HARDWARE\\DESCRIPTION\\System\\BIOS");
    SeedBiosSystemInfo(L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation");
    SeedBiosSystemInfo(L"SYSTEM\\ControlSet001\\Control\\SystemInformation");

    auto SeedCleanPci = [&](const std::wstring& RootName) {
        std::wstring PciRoot = VirtualFs::GetVregRoot() + L"HKEY_LOCAL_MACHINE\\SYSTEM\\" + RootName + L"\\Enum\\PCI";
        std::error_code PciEc;
        if (std::filesystem::exists(PciRoot, PciEc)) {
            for (const auto& Ent : std::filesystem::directory_iterator(PciRoot, PciEc)) {
                std::wstring Name = Ent.path().filename().wstring();
                std::wstring Lower = Name;
                for (auto& Ch : Lower) Ch = (wchar_t)std::towlower(Ch);
                if (Lower.find(L"15ad") != std::wstring::npos || Lower.find(L"vmware") != std::wstring::npos) {
                    std::filesystem::remove_all(Ent.path(), PciEc);
                }
            }
        }
        const wchar_t* EmptyVal = L"";
        VirtualReg::WriteValueToFile(PciRoot, nullptr, 1, EmptyVal, sizeof(wchar_t));
        std::wstring DevInst = PciRoot + L"\\VEN_8086&DEV_0000&SUBSYS_00000000&REV_00\\3&00000000&0&00";
        const wchar_t* DevDesc = L"PCI standard host CPU bridge";
        const wchar_t* Mfg = L"(Standard system devices)";
        const wchar_t* Svc = L"pci";
        VirtualReg::WriteValueToFile(DevInst, L"DeviceDesc", 1, DevDesc, (ULONG)((wcslen(DevDesc) + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(DevInst, L"Mfg", 1, Mfg, (ULONG)((wcslen(Mfg) + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(DevInst, L"Service", 1, Svc, (ULONG)((wcslen(Svc) + 1) * sizeof(wchar_t)));
    };
    SeedCleanPci(L"CurrentControlSet");
    SeedCleanPci(L"ControlSet001");
    if (KevlarGlobal::DisableTpm) {
        TbsTpm::EnsureNonTpmVreg();
    } else {
        TbsTpm::EnsureProvisionedVreg();
    }
}

void LogPsLoadedModuleList() {
    Logger::Log("{CYN}=== PsLoadedModuleList validation ==={RESET}\n");
    uint64_t ListHead = (uint64_t)Environment::PsLoadedModuleList;
    Logger::Log("{GRY}PsLoadedModuleList sentinel at UC {WHT}0x%llx{RESET}\n", ListHead);

    auto SentinelHost = (LIST_ENTRY*)UnicornMem::UcToHost(ListHead);
    if (!SentinelHost) {
        Logger::Log("{RED}PsLoadedModuleList sentinel host lookup FAILED{RESET}\n");
        return;
    }

    uint64_t CurrentUc = (uint64_t)SentinelHost->Flink;
    int ModCount = 0;
    while (CurrentUc && CurrentUc != ListHead && ModCount < 300) {
        auto CurrentHost = (KLDR_DATA_TABLE_ENTRY*)UnicornMem::UcToHost(CurrentUc);
        if (!CurrentHost) {
            Logger::Log("{RED}  [%d] UC 0x%llx -> HOST NULL (broken link!){RESET}\n", ModCount, CurrentUc);
            break;
        }

        uint64_t DllBaseVal = (uint64_t)CurrentHost->DllBase;

        wchar_t NameBuf[256] = { 0 };
        if (CurrentHost->BaseDllName.Buffer && CurrentHost->BaseDllName.Length > 0) {
            auto NameHost = (wchar_t*)UnicornMem::UcToHost((uint64_t)CurrentHost->BaseDllName.Buffer);
            if (NameHost) {
                size_t CopyLen = CurrentHost->BaseDllName.Length / sizeof(wchar_t);
                if (CopyLen > 255) CopyLen = 255;
                memcpy(NameBuf, NameHost, CopyLen * sizeof(wchar_t));
            }
        }

        if (DllBaseVal != 0) {
            Logger::Log("{GRY}  [%d] UC {WHT}0x%llx{GRY}: DllBase={WHT}0x%llx {GRY}Size={WHT}0x%x {GRY}Name={WHT}%ws{RESET}\n",
                ModCount, CurrentUc, DllBaseVal, CurrentHost->SizeOfImage, NameBuf);
        }

        CurrentUc = (uint64_t)CurrentHost->InLoadOrderLinks.Flink;
        ModCount++;
    }
    Logger::Log("{CYN}=== %d modules in list ==={RESET}\n", ModCount);
}

} // namespace KevlarHost
