#include "core/loader/nt_path_helpers.h"
#include "include/common.h"
#include <cstring>
#include <cwchar>

OBJECT_ATTRIBUTES TranslateObjAttr(OBJECT_ATTRIBUTES* UcOa, OBJECT_ATTRIBUTES& LocalOa, UNICODE_STRING& LocalName) {
    memset(&LocalOa, 0, sizeof(LocalOa));
    memset(&LocalName, 0, sizeof(LocalName));
    if (!UcOa) return LocalOa;
    auto HostOa = UcPtr(UcOa);
    if (!HostOa) return LocalOa;
    LocalOa = *HostOa;
    LocalOa.RootDirectory = nullptr;
    LocalOa.Attributes &= ~0x200;
    LocalOa.SecurityDescriptor = nullptr;
    LocalOa.SecurityQualityOfService = nullptr;
    if (HostOa->ObjectName) {
        auto HostName = UcPtr(HostOa->ObjectName);
        if (HostName) {
            LocalName = *HostName;
            LocalName.Buffer = LocalName.Buffer ? UcPtr(LocalName.Buffer) : nullptr;
            LocalOa.ObjectName = &LocalName;
        } else {
            LocalOa.ObjectName = nullptr;
        }
    }
    return LocalOa;
}

void RewriteSystemRootPath(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage) {
    if (!Oa.ObjectName || !Oa.ObjectName->Buffer) return;
    std::wstring Path(Oa.ObjectName->Buffer, Oa.ObjectName->Length / sizeof(wchar_t));
    bool Changed = false;
    if (_wcsnicmp(Path.c_str(), L"\\SystemRoot\\", 12) == 0) {
        Storage = L"\\??\\C:\\Windows\\" + Path.substr(12);
        Changed = true;
    } else if (_wcsnicmp(Path.c_str(), L"SystemRoot\\", 11) == 0) {
        Storage = L"\\??\\C:\\Windows\\" + Path.substr(11);
        Changed = true;
    }
    if (Changed) {
        Name.Buffer = (PWSTR)Storage.c_str();
        Name.Length = (USHORT)(Storage.size() * sizeof(wchar_t));
        Name.MaximumLength = Name.Length + sizeof(wchar_t);
        Oa.ObjectName = &Name;
    }
}

bool RewriteDumpMiniportAlias(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage) {
    if (!Oa.ObjectName || !Oa.ObjectName->Buffer || Oa.ObjectName->Length == 0) return false;
    std::wstring Path(Oa.ObjectName->Buffer, Oa.ObjectName->Length / sizeof(wchar_t));
    size_t Slash = Path.find_last_of(L'\\');
    std::wstring Dir = (Slash == std::wstring::npos) ? L"" : Path.substr(0, Slash + 1);
    std::wstring Fname = (Slash == std::wstring::npos) ? Path : Path.substr(Slash + 1);
    if (_wcsnicmp(Fname.c_str(), L"dump_", 5) != 0) return false;
    std::wstring Mapped;
    if (_wcsicmp(Fname.c_str(), L"dump_dumpfve.sys") == 0) {
        Mapped = L"fvevol.sys";
    } else if (_wcsnicmp(Fname.c_str(), L"dump_dump", 9) == 0 && Fname.size() > 9) {
        Mapped = Fname.substr(9);
    } else if (Fname.size() > 5) {
        Mapped = Fname.substr(5);
    } else {
        return false;
    }
    Storage = Dir + Mapped;
    Name.Buffer = (PWSTR)Storage.c_str();
    Name.Length = (USHORT)(Storage.size() * sizeof(wchar_t));
    Name.MaximumLength = Name.Length + sizeof(wchar_t);
    Oa.ObjectName = &Name;
    return true;
}
