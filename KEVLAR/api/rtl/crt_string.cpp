#include "crt_string.h"
#include "core/debug/gdb_stub.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include <cstdio>
#include <cstdlib>
#include <cwctype>

EXCEPTION_DISPOSITION _c_exception(_EXCEPTION_RECORD* ExceptionRecord, void* EstablisherFrame, _CONTEXT* ContextRecord,
    _DISPATCHER_CONTEXT* DispatcherContext) {
    (void)ExceptionRecord; (void)EstablisherFrame; (void)ContextRecord; (void)DispatcherContext;
    return ExceptionContinueSearch;
}

static uc_engine* GetActiveEngineForCrt() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

void RaiseGuestExceptionFromHook(uint32_t ExceptionCode, uint64_t FaultAddr, uint64_t AccessType) {
    uc_engine* Uc = GetActiveEngineForCrt();
    if (!Uc)
        return;

    uint64_t Rsp = 0, RetRip = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
    if (auto* HostSp = (const uint64_t*)UnicornMem::UcToHost(Rsp)) {
        RetRip = *HostSp;
    } else {
        uc_mem_read(Uc, Rsp, &RetRip, sizeof(RetRip));
    }
    Rsp += 8;
    uint64_t ScopeRip = (RetRip > 0) ? (RetRip - 1) : RetRip;
    uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
    uc_reg_write(Uc, UC_X86_REG_RIP, &ScopeRip);

    if (SehDispatch::DispatchException(Uc, ExceptionCode, FaultAddr, AccessType)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        return;
    }

    Logger::Log("{RED}\tUnhandled guest exception 0x%08x raised from hook (caller=0x%llx){RESET}\n", ExceptionCode, RetRip);
    if (GdbStub::IsActive()) {
        bool Redirected = false;
        uint64_t NewRip = 0;
        GdbStub::NotifyTrap(Uc, ScopeRip, 5 /*SIGTRAP*/, &Redirected, &NewRip);
        if (Redirected && !KevlarGlobal::StopRequested) {
            uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
            uc_emu_stop(Uc);
            return;
        }
    }
    if (Uc == UnicornEmu::PrimaryEngine) {
        KevlarGlobal::StopRequested = true;
        KevlarGlobal::SetStopReason("unhandled_hook_exception");
    }
    uc_emu_stop(Uc);
}

namespace KevlarFormat {

enum class LenMod { None, hh, h, l, ll, w, z };

static std::wstring NarrowToWideBounded(const char* S, size_t MaxChars) {
    if (!S) return L"(null)";
    std::wstring Out;
    for (size_t I = 0; I < MaxChars && S[I] != '\0'; ++I)
        Out.push_back((wchar_t)(uint8_t)S[I]);
    return Out;
}

static std::wstring NarrowToWideExact(const char* S, size_t ExactChars) {
    if (!S) return L"(null)";
    std::wstring Out;
    Out.reserve(ExactChars);
    for (size_t I = 0; I < ExactChars; ++I)
        Out.push_back((wchar_t)(uint8_t)S[I]);
    return Out;
}

static std::wstring WideBounded(const wchar_t* S, size_t MaxChars) {
    if (!S) return L"(null)";
    std::wstring Out;
    for (size_t I = 0; I < MaxChars && S[I] != L'\0'; ++I)
        Out.push_back(S[I]);
    return Out;
}

int FormatWideFromUc(const wchar_t* HostFmt, const uint64_t* Args, size_t ArgCount, std::wstring& Out) {
    Out.clear();
    if (!HostFmt) return -1;

    size_t ArgIdx = 0;
    auto NextArg = [&]() -> uint64_t {
        return (Args && ArgIdx < ArgCount) ? Args[ArgIdx++] : 0ULL;
    };

    for (const wchar_t* P = HostFmt; *P != L'\0'; ) {
        if (*P != L'%') {
            Out.push_back(*P++);
            continue;
        }
        ++P;
        if (*P == L'\0') break;
        if (*P == L'%') {
            Out.push_back(L'%');
            ++P;
            continue;
        }

        bool LeftAlign = false, ShowPlus = false, SpaceSign = false, AltForm = false, ZeroPad = false;
        for (;;) {
            if (*P == L'-') { LeftAlign = true; ++P; }
            else if (*P == L'+') { ShowPlus = true; ++P; }
            else if (*P == L' ') { SpaceSign = true; ++P; }
            else if (*P == L'#') { AltForm = true; ++P; }
            else if (*P == L'0') { ZeroPad = true; ++P; }
            else break;
        }
        if (LeftAlign) ZeroPad = false;

        int Width = 0;
        if (*P == L'*') {
            Width = (int)(int32_t)NextArg();
            if (Width < 0) { LeftAlign = true; ZeroPad = false; Width = -Width; }
            ++P;
        } else {
            while (*P >= L'0' && *P <= L'9') {
                Width = Width * 10 + (int)(*P - L'0');
                ++P;
            }
        }
        if (Width > 4096) Width = 4096;

        int Precision = -1;
        if (*P == L'.') {
            ++P;
            if (*P == L'*') {
                Precision = (int)(int32_t)NextArg();
                ++P;
            } else {
                Precision = 0;
                while (*P >= L'0' && *P <= L'9') {
                    Precision = Precision * 10 + (int)(*P - L'0');
                    ++P;
                }
            }
        }

        LenMod Mod = LenMod::None;
        if (P[0] == L'h' && P[1] == L'h') { Mod = LenMod::hh; P += 2; }
        else if (P[0] == L'h') { Mod = LenMod::h; ++P; }
        else if (P[0] == L'l' && P[1] == L'l') { Mod = LenMod::ll; P += 2; }
        else if (P[0] == L'l') { Mod = LenMod::l; ++P; }
        else if (P[0] == L'w') { Mod = LenMod::w; ++P; }
        else if (P[0] == L'z' || P[0] == L't') { Mod = LenMod::ll; ++P; }
        else if (P[0] == L'I' && P[1] == L'6' && P[2] == L'4') { Mod = LenMod::ll; P += 3; }
        else if (P[0] == L'I' && P[1] == L'3' && P[2] == L'2') { Mod = LenMod::l; P += 3; }
        else if (P[0] == L'I') { Mod = LenMod::ll; ++P; }

        wchar_t Spec = *P;
        if (!Spec) break;
        ++P;

        std::wstring Piece;
        auto ApplyWidth = [&](const std::wstring& Body, wchar_t PadChar) {
            if ((int)Body.size() >= Width) {
                Out += Body;
                return;
            }
            size_t PadCount = (size_t)(Width - (int)Body.size());
            if (LeftAlign) {
                Out += Body;
                Out.append(PadCount, L' ');
            } else {
                Out.append(PadCount, PadChar);
                Out += Body;
            }
        };

        if (Spec == L's' || Spec == L'S') {
            uint64_t PtrUc = NextArg();
            bool IsWideStr = (Spec == L's');
            if (Mod == LenMod::h) IsWideStr = false;
            else if (Mod == LenMod::l || Mod == LenMod::w) IsWideStr = true;

            size_t MaxChars = (Precision >= 0) ? (size_t)Precision : 2048u;
            if (!PtrUc) {
                Piece = L"(null)";
                if (Precision >= 0 && Piece.size() > (size_t)Precision)
                    Piece.resize((size_t)Precision);
            } else if (IsWideStr) {
                const wchar_t* HostW = (const wchar_t*)UnicornMem::UcToHost(PtrUc);
                Piece = HostW ? WideBounded(HostW, MaxChars) : L"(unmapped)";
            } else {
                const char* HostA = (const char*)UnicornMem::UcToHost(PtrUc);
                Piece = HostA ? NarrowToWideBounded(HostA, MaxChars) : L"(unmapped)";
            }
            ApplyWidth(Piece, L' ');
        } else if (Spec == L'Z') {
            uint64_t StrStructUc = NextArg();
            bool IsUnicodeStruct = (Mod == LenMod::w || Mod == LenMod::l);
            if (!StrStructUc) {
                Piece = L"(null)";
            } else if (IsUnicodeStruct) {
                auto* Us = (const UNICODE_STRING*)UnicornMem::UcToHost(StrStructUc);
                if (!Us) {
                    Piece = L"(unmapped)";
                } else if (Us->Length == 0 || !Us->Buffer) {
                    Piece.clear();
                } else {
                    const wchar_t* Buf = (const wchar_t*)UnicornMem::UcToHost((uint64_t)Us->Buffer);
                    size_t Chars = Us->Length / sizeof(wchar_t);
                    if (Precision >= 0 && Chars > (size_t)Precision) Chars = (size_t)Precision;
                    Piece = Buf ? std::wstring(Buf, Chars) : L"(unmapped)";
                }
            } else {
                auto* As = (const STRING*)UnicornMem::UcToHost(StrStructUc);
                if (!As) {
                    Piece = L"(unmapped)";
                } else if (As->Length == 0 || !As->Buffer) {
                    Piece.clear();
                } else {
                    const char* Buf = (const char*)UnicornMem::UcToHost((uint64_t)As->Buffer);
                    size_t Chars = As->Length;
                    if (Precision >= 0 && Chars > (size_t)Precision) Chars = (size_t)Precision;
                    Piece = Buf ? NarrowToWideExact(Buf, Chars) : L"(unmapped)";
                }
            }
            ApplyWidth(Piece, L' ');
        } else if (Spec == L'c' || Spec == L'C') {
            uint64_t RawCh = NextArg();
            bool IsWideCh = (Spec == L'c');
            if (Mod == LenMod::h) IsWideCh = false;
            else if (Mod == LenMod::l || Mod == LenMod::w) IsWideCh = true;
            wchar_t Ch = IsWideCh ? (wchar_t)(RawCh & 0xFFFFu) : (wchar_t)(RawCh & 0xFFu);
            Piece.assign(1, Ch);
            ApplyWidth(Piece, L' ');
        } else if (Spec == L'd' || Spec == L'i') {
            uint64_t Raw = NextArg();
            int64_t Val = 0;
            if (Mod == LenMod::ll) Val = (int64_t)Raw;
            else if (Mod == LenMod::h) Val = (int16_t)(Raw & 0xFFFFu);
            else if (Mod == LenMod::hh) Val = (int8_t)(Raw & 0xFFu);
            else Val = (int32_t)(Raw & 0xFFFFFFFFu);

            wchar_t NumBuf[128] = {};
            wchar_t SubFmt[32] = {};
            swprintf_s(SubFmt, L"%%%s%s%s%d%slld",
                LeftAlign ? L"-" : L"", ShowPlus ? L"+" : (SpaceSign ? L" " : L""),
                ZeroPad && Precision < 0 ? L"0" : L"", Width,
                Precision >= 0 ? (L"." + std::to_wstring(Precision)).c_str() : L"");
            swprintf_s(NumBuf, SubFmt, (long long)Val);
            Out += NumBuf;
        } else if (Spec == L'u' || Spec == L'o' || Spec == L'x' || Spec == L'X' || Spec == L'p') {
            uint64_t Raw = NextArg();
            uint64_t Val = 0;
            if (Spec == L'p' || Mod == LenMod::ll) Val = Raw;
            else if (Mod == LenMod::h) Val = Raw & 0xFFFFULL;
            else if (Mod == LenMod::hh) Val = Raw & 0xFFULL;
            else Val = Raw & 0xFFFFFFFFULL;

            wchar_t NumBuf[128] = {};
            if (Spec == L'p') {
                swprintf_s(NumBuf, L"%016llX", (unsigned long long)Val);
                ApplyWidth(NumBuf, L' ');
            } else {
                wchar_t SubFmt[32] = {};
                swprintf_s(SubFmt, L"%%%s%s%s%d%sll%lc",
                    LeftAlign ? L"-" : L"", AltForm ? L"#" : L"",
                    ZeroPad && Precision < 0 ? L"0" : L"", Width,
                    Precision >= 0 ? (L"." + std::to_wstring(Precision)).c_str() : L"",
                    Spec);
                swprintf_s(NumBuf, SubFmt, (unsigned long long)Val);
                Out += NumBuf;
            }
        } else {
            Out.push_back(Spec);
        }
    }

    return (int)Out.size();
}

int FormatNarrowFromUc(const char* HostFmt, const uint64_t* Args, size_t ArgCount, std::string& Out) {
    Out.clear();
    if (!HostFmt) return -1;

    // Convert narrow format string to wide, swapping bare %s <-> %S (when no h/l/w modifier is present)
    // so FormatWideFromUc applies narrow printf %s/%S defaults accurately!
    std::wstring WideFmt;
    for (const char* P = HostFmt; *P != '\0'; ) {
        if (*P != '%') {
            WideFmt.push_back((wchar_t)(uint8_t)*P++);
            continue;
        }
        WideFmt.push_back(L'%');
        ++P;
        if (*P == '\0') break;
        if (*P == '%') {
            WideFmt.push_back(L'%');
            ++P;
            continue;
        }
        bool HasCharWidthMod = false;
        while (*P && !isalpha((unsigned char)*P) && *P != '%') {
            WideFmt.push_back((wchar_t)(uint8_t)*P++);
        }
        while (*P == 'h' || *P == 'l' || *P == 'w' || *P == 'z' || *P == 't' || *P == 'I' || (*P >= '0' && *P <= '9')) {
            if (*P == 'h' || *P == 'l' || *P == 'w') HasCharWidthMod = true;
            WideFmt.push_back((wchar_t)(uint8_t)*P++);
        }
        if (!*P) break;
        char Spec = *P++;
        if (!HasCharWidthMod) {
            if (Spec == 's') Spec = 'S';
            else if (Spec == 'S') Spec = 's';
            else if (Spec == 'c') Spec = 'C';
            else if (Spec == 'C') Spec = 'c';
        }
        WideFmt.push_back((wchar_t)(uint8_t)Spec);
    }

    std::wstring WideOut;
    int Res = FormatWideFromUc(WideFmt.c_str(), Args, ArgCount, WideOut);
    if (Res < 0) return -1;

    if (!WideOut.empty()) {
        int Bytes = WideCharToMultiByte(CP_UTF8, 0, WideOut.data(), (int)WideOut.size(), nullptr, 0, nullptr, nullptr);
        if (Bytes > 0) {
            Out.assign((size_t)Bytes, '\0');
            WideCharToMultiByte(CP_UTF8, 0, WideOut.data(), (int)WideOut.size(), Out.data(), Bytes, nullptr, nullptr);
        }
    }
    return (int)Out.size();
}

} // namespace KevlarFormat

static void ReadGuestVaList(va_list ArgPtr, uint64_t OutArgs[24]) {
    memset(OutArgs, 0, sizeof(uint64_t) * 24);
    uint64_t UcArgPtr = (uint64_t)ArgPtr;
    if (!UcArgPtr) return;
    if (auto* HostArgBase = (const uint64_t*)UnicornMem::UcToHost(UcArgPtr)) {
        for (int I = 0; I < 24; ++I) {
            if (auto* Slot = (const uint64_t*)UnicornMem::UcToHost(UcArgPtr + (uint64_t)I * 8ULL))
                OutArgs[I] = *Slot;
            else
                break;
        }
        (void)HostArgBase;
    } else if (auto* Uc = GetActiveEngineForCrt()) {
        uc_mem_read(Uc, UcArgPtr, OutArgs, sizeof(uint64_t) * 24);
    }
}

int h_vswprintf_s(wchar_t* Buffer, size_t NumberOfElements, const wchar_t* Format, va_list ArgPtr) {
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostFmt = Format ? UcPtr((wchar_t*)Format) : nullptr;
    if (!HostBuf || !HostFmt || NumberOfElements == 0)
        return -1;

    uint64_t RawArgs[24];
    ReadGuestVaList(ArgPtr, RawArgs);
    std::wstring Formatted;
    KevlarFormat::FormatWideFromUc(HostFmt, RawArgs, 24, Formatted);

    if (Formatted.size() + 1 > NumberOfElements) {
        size_t CopyChars = NumberOfElements - 1;
        if (CopyChars > 0) memcpy(HostBuf, Formatted.data(), CopyChars * sizeof(wchar_t));
        HostBuf[CopyChars] = L'\0';
        return -1;
    }
    memcpy(HostBuf, Formatted.c_str(), (Formatted.size() + 1) * sizeof(wchar_t));
    return (int)Formatted.size();
}

int h_swprintf_s(wchar_t* Buffer, size_t SizeOfBuffer, const wchar_t* Format, ...) {
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostFmt = Format ? UcPtr((wchar_t*)Format) : nullptr;
    if (!HostBuf || !HostFmt || SizeOfBuffer == 0)
        return -1;

    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, Format);
    for (int I = 0; I < 13; ++I)
        RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);

    std::wstring Formatted;
    KevlarFormat::FormatWideFromUc(HostFmt, RawArgs, 13, Formatted);
    if (Formatted.size() + 1 > SizeOfBuffer) {
        size_t CopyChars = SizeOfBuffer - 1;
        if (CopyChars > 0) memcpy(HostBuf, Formatted.data(), CopyChars * sizeof(wchar_t));
        HostBuf[CopyChars] = L'\0';
        return -1;
    }
    memcpy(HostBuf, Formatted.c_str(), (Formatted.size() + 1) * sizeof(wchar_t));
    return (int)Formatted.size();
}

int h__vsnwprintf(wchar_t* buffer, size_t count, const wchar_t* format, va_list argptr) {
    auto HostFmt = format ? UcPtr((wchar_t*)format) : nullptr;
    if (!HostFmt)
        return -1;
    uint64_t RawArgs[24];
    ReadGuestVaList(argptr, RawArgs);
    std::wstring Formatted;
    KevlarFormat::FormatWideFromUc(HostFmt, RawArgs, 24, Formatted);

    if (!buffer && count == 0)
        return (int)Formatted.size();
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    if (!HostBuf)
        return -1;
    if (Formatted.size() < count) {
        memcpy(HostBuf, Formatted.c_str(), (Formatted.size() + 1) * sizeof(wchar_t));
        return (int)Formatted.size();
    }
    if (Formatted.size() == count) {
        if (count > 0) memcpy(HostBuf, Formatted.data(), count * sizeof(wchar_t));
        return (int)count;
    }
    if (count > 0)
        memcpy(HostBuf, Formatted.data(), count * sizeof(wchar_t));
    return -1;
}

int h__vsnwprintf_s(wchar_t* buffer, size_t sizeOfBuffer, size_t count, const wchar_t* format, va_list argptr) {
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    auto HostFmt = format ? UcPtr((wchar_t*)format) : nullptr;
    if (!HostBuf || !HostFmt || sizeOfBuffer == 0)
        return -1;
    uint64_t RawArgs[24];
    ReadGuestVaList(argptr, RawArgs);
    std::wstring Formatted;
    KevlarFormat::FormatWideFromUc(HostFmt, RawArgs, 24, Formatted);

    size_t MaxCopy = (count == _TRUNCATE || count >= sizeOfBuffer) ? (sizeOfBuffer - 1) : count;
    if (Formatted.size() <= MaxCopy) {
        memcpy(HostBuf, Formatted.c_str(), (Formatted.size() + 1) * sizeof(wchar_t));
        return (int)Formatted.size();
    }
    if (count == _TRUNCATE) {
        if (MaxCopy > 0) memcpy(HostBuf, Formatted.data(), MaxCopy * sizeof(wchar_t));
        HostBuf[MaxCopy] = L'\0';
        return -1;
    }
    HostBuf[0] = L'\0';
    return -1;
}

int h__snwprintf(wchar_t* buffer, size_t count, const wchar_t* format, ...) {
    auto HostFmt = format ? UcPtr((wchar_t*)format) : nullptr;
    if (!HostFmt) return -1;
    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, format);
    for (int I = 0; I < 13; ++I) RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);

    std::wstring Formatted;
    KevlarFormat::FormatWideFromUc(HostFmt, RawArgs, 13, Formatted);
    if (!buffer && count == 0) return (int)Formatted.size();
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    if (!HostBuf) return -1;
    if (Formatted.size() < count) {
        memcpy(HostBuf, Formatted.c_str(), (Formatted.size() + 1) * sizeof(wchar_t));
        return (int)Formatted.size();
    }
    if (count > 0) memcpy(HostBuf, Formatted.data(), count * sizeof(wchar_t));
    return (Formatted.size() == count) ? (int)count : -1;
}

int h_vsprintf_s(char* Buffer, size_t NumberOfElements, const char* Format, va_list ArgPtr) {
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostFmt = Format ? UcPtr((char*)Format) : nullptr;
    if (!HostBuf || !HostFmt || NumberOfElements == 0)
        return -1;
    uint64_t RawArgs[24];
    ReadGuestVaList(ArgPtr, RawArgs);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 24, Formatted);
    if (Formatted.size() + 1 > NumberOfElements) {
        size_t CopyBytes = NumberOfElements - 1;
        if (CopyBytes > 0) memcpy(HostBuf, Formatted.data(), CopyBytes);
        HostBuf[CopyBytes] = '\0';
        return -1;
    }
    memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
    return (int)Formatted.size();
}

int h_sprintf_s(char* Buffer, size_t SizeOfBuffer, const char* Format, ...) {
    auto HostBuf = Buffer ? UcPtr(Buffer) : nullptr;
    auto HostFmt = Format ? UcPtr((char*)Format) : nullptr;
    if (!HostBuf || !HostFmt || SizeOfBuffer == 0)
        return -1;
    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, Format);
    for (int I = 0; I < 13; ++I) RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);

    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 13, Formatted);
    if (Formatted.size() + 1 > SizeOfBuffer) {
        size_t CopyBytes = SizeOfBuffer - 1;
        if (CopyBytes > 0) memcpy(HostBuf, Formatted.data(), CopyBytes);
        HostBuf[CopyBytes] = '\0';
        return -1;
    }
    memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
    return (int)Formatted.size();
}

int h__vsnprintf(char* buffer, size_t count, const char* format, va_list argptr) {
    auto HostFmt = format ? UcPtr((char*)format) : nullptr;
    if (!HostFmt) return -1;
    uint64_t RawArgs[24];
    ReadGuestVaList(argptr, RawArgs);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 24, Formatted);
    if (!buffer && count == 0) return (int)Formatted.size();
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    if (!HostBuf) return -1;
    if (Formatted.size() < count) {
        memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
        return (int)Formatted.size();
    }
    if (count > 0) memcpy(HostBuf, Formatted.data(), count);
    return (Formatted.size() == count) ? (int)count : -1;
}

int h__vsnprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, va_list argptr) {
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    auto HostFmt = format ? UcPtr((char*)format) : nullptr;
    if (!HostBuf || !HostFmt || sizeOfBuffer == 0) return -1;
    uint64_t RawArgs[24];
    ReadGuestVaList(argptr, RawArgs);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 24, Formatted);
    size_t MaxCopy = (count == _TRUNCATE || count >= sizeOfBuffer) ? (sizeOfBuffer - 1) : count;
    if (Formatted.size() <= MaxCopy) {
        memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
        return (int)Formatted.size();
    }
    if (count == _TRUNCATE) {
        if (MaxCopy > 0) memcpy(HostBuf, Formatted.data(), MaxCopy);
        HostBuf[MaxCopy] = '\0';
        return -1;
    }
    HostBuf[0] = '\0';
    return -1;
}

int h__snprintf(char* buffer, size_t count, const char* format, ...) {
    auto HostFmt = format ? UcPtr((char*)format) : nullptr;
    if (!HostFmt) return -1;
    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, format);
    for (int I = 0; I < 13; ++I) RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 13, Formatted);
    if (!buffer && count == 0) return (int)Formatted.size();
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    if (!HostBuf) return -1;
    if (Formatted.size() < count) {
        memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
        return (int)Formatted.size();
    }
    if (count > 0) memcpy(HostBuf, Formatted.data(), count);
    return (Formatted.size() == count) ? (int)count : -1;
}

int h__snprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, ...) {
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    auto HostFmt = format ? UcPtr((char*)format) : nullptr;
    if (!HostBuf || !HostFmt || sizeOfBuffer == 0) return -1;
    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, format);
    for (int I = 0; I < 12; ++I) RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 12, Formatted);
    size_t MaxCopy = (count == _TRUNCATE || count >= sizeOfBuffer) ? (sizeOfBuffer - 1) : count;
    if (Formatted.size() <= MaxCopy) {
        memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
        return (int)Formatted.size();
    }
    if (count == _TRUNCATE) {
        if (MaxCopy > 0) memcpy(HostBuf, Formatted.data(), MaxCopy);
        HostBuf[MaxCopy] = '\0';
        return -1;
    }
    HostBuf[0] = '\0';
    return -1;
}

int h_sprintf(char* buffer, const char* format, ...) {
    auto HostBuf = buffer ? UcPtr(buffer) : nullptr;
    auto HostFmt = format ? UcPtr((char*)format) : nullptr;
    if (!HostBuf || !HostFmt) return -1;
    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, format);
    for (int I = 0; I < 14; ++I) RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);
    std::string Formatted;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 14, Formatted);
    memcpy(HostBuf, Formatted.c_str(), Formatted.size() + 1);
    return (int)Formatted.size();
}

errno_t h_wcscpy_s(wchar_t* dest, rsize_t dest_size, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    size_t I = 0;
    for (; I < dest_size; ++I) {
        HostDest[I] = HostSrc[I];
        if (HostSrc[I] == L'\0') return 0;
    }
    HostDest[0] = L'\0';
    return ERANGE;
}

errno_t h_wcscat_s(wchar_t* strDestination, size_t numberOfElements, const wchar_t* strSource) {
    auto HostDest = strDestination ? UcPtr(strDestination) : nullptr;
    auto HostSrc = strSource ? UcPtr((wchar_t*)strSource) : nullptr;
    if (!HostDest || numberOfElements == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    size_t DLen = 0;
    while (DLen < numberOfElements && HostDest[DLen] != L'\0') ++DLen;
    if (DLen >= numberOfElements) { HostDest[0] = L'\0'; return EINVAL; }
    size_t I = 0;
    for (; DLen + I < numberOfElements; ++I) {
        HostDest[DLen + I] = HostSrc[I];
        if (HostSrc[I] == L'\0') return 0;
    }
    HostDest[0] = L'\0';
    return ERANGE;
}

errno_t h_wcsncpy_s(wchar_t* dest, rsize_t dest_size, const wchar_t* src, rsize_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    if (count == 0) { HostDest[0] = L'\0'; return 0; }
    size_t Limit = (count == _TRUNCATE) ? (dest_size - 1) : count;
    size_t I = 0;
    for (; I < Limit && I < dest_size - 1; ++I) {
        if (HostSrc[I] == L'\0') { HostDest[I] = L'\0'; return 0; }
        HostDest[I] = HostSrc[I];
    }
    HostDest[I] = L'\0';
    if (count == _TRUNCATE) return (HostSrc[I] == L'\0') ? 0 : STRUNCATE;
    if (I == Limit && I < dest_size) return 0;
    if (count == dest_size && I == dest_size - 1 && HostSrc[I] == L'\0') return 0;
    HostDest[0] = L'\0';
    return ERANGE;
}

static size_t GuestRemainingBytes(const void* GuestPtr) {
    constexpr size_t kFallbackCap = 64u * 1024u;
    if (!GuestPtr) return 0;
    uint64_t Va = (uint64_t)(uintptr_t)GuestPtr;
    uint64_t Base = 0, Size = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Va, Base, Host, Size) && Host && Va >= Base && Va < Base + Size) {
        return (size_t)((Base + Size) - Va);
    }
    return kFallbackCap;
}

wchar_t* h_wcscpy(wchar_t* dest, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        const size_t Lim = (std::min)(MaxDest, MaxSrc);
        if (Lim > 0) {
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != L'\0'; ++I) {
                HostDest[I] = HostSrc[I];
            }
            HostDest[I] = L'\0';
        }
    }
    return dest;
}

wchar_t* h_wcscat(wchar_t* dest, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        size_t DLen = 0;
        while (DLen < MaxDest && HostDest[DLen] != L'\0') ++DLen;
        if (DLen < MaxDest) {
            const size_t Rem = MaxDest - DLen;
            const size_t Lim = (std::min)(Rem, MaxSrc);
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != L'\0'; ++I) {
                HostDest[DLen + I] = HostSrc[I];
            }
            HostDest[DLen + I] = L'\0';
        }
    }
    return dest;
}

wchar_t* h_wcsncpy(wchar_t* dest, const wchar_t* src, size_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc && count > 0) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        const size_t SafeCount = (std::min)(count, MaxDest);
        const size_t CopyLim = (std::min)(SafeCount, MaxSrc);
        size_t I = 0;
        for (; I < CopyLim && HostSrc[I] != L'\0'; ++I) {
            HostDest[I] = HostSrc[I];
        }
        for (; I < SafeCount; ++I) {
            HostDest[I] = L'\0';
        }
    }
    return dest;
}

errno_t h_strcpy_s(char* dest, rsize_t dest_size, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    size_t I = 0;
    for (; I < dest_size; ++I) {
        HostDest[I] = HostSrc[I];
        if (HostSrc[I] == '\0') return 0;
    }
    HostDest[0] = '\0';
    return ERANGE;
}

errno_t h_strcat_s(char* dest, rsize_t dest_size, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    size_t DLen = 0;
    while (DLen < dest_size && HostDest[DLen] != '\0') ++DLen;
    if (DLen >= dest_size) { HostDest[0] = '\0'; return EINVAL; }
    size_t I = 0;
    for (; DLen + I < dest_size; ++I) {
        HostDest[DLen + I] = HostSrc[I];
        if (HostSrc[I] == '\0') return 0;
    }
    HostDest[0] = '\0';
    return ERANGE;
}

errno_t h_strncpy_s(char* dest, rsize_t dest_size, const char* src, rsize_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    if (count == 0) { HostDest[0] = '\0'; return 0; }
    size_t Limit = (count == _TRUNCATE) ? (dest_size - 1) : count;
    size_t I = 0;
    for (; I < Limit && I < dest_size - 1; ++I) {
        if (HostSrc[I] == '\0') { HostDest[I] = '\0'; return 0; }
        HostDest[I] = HostSrc[I];
    }
    HostDest[I] = '\0';
    if (count == _TRUNCATE) return (HostSrc[I] == '\0') ? 0 : STRUNCATE;
    if (I == Limit && (I < dest_size)) return 0;
    if (count == dest_size && I == dest_size - 1 && HostSrc[I] == '\0') return 0;
    HostDest[0] = '\0';
    return ERANGE;
}

char* h_strcpy(char* dest, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t Lim = (std::min)(GuestRemainingBytes(dest), GuestRemainingBytes(src));
        if (Lim > 0) {
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != '\0'; ++I) {
                HostDest[I] = HostSrc[I];
            }
            HostDest[I] = '\0';
        }
    }
    return dest;
}

char* h_strcat(char* dest, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest);
        const size_t MaxSrc = GuestRemainingBytes(src);
        size_t DLen = 0;
        while (DLen < MaxDest && HostDest[DLen] != '\0') ++DLen;
        if (DLen < MaxDest) {
            const size_t Lim = (std::min)(MaxDest - DLen, MaxSrc);
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != '\0'; ++I) {
                HostDest[DLen + I] = HostSrc[I];
            }
            HostDest[DLen + I] = '\0';
        }
    }
    return dest;
}

char* h_strncpy(char* dest, const char* src, size_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc && count > 0) {
        const size_t SafeCount = (std::min)(count, GuestRemainingBytes(dest));
        const size_t CopyLim = (std::min)(SafeCount, GuestRemainingBytes(src));
        size_t I = 0;
        for (; I < CopyLim && HostSrc[I] != '\0'; ++I) {
            HostDest[I] = HostSrc[I];
        }
        for (; I < SafeCount; ++I) {
            HostDest[I] = '\0';
        }
    }
    return dest;
}

static void ValidateUserProbe(void* address, size_t len, ULONG align, bool IsWrite) {
    if (len == 0)
        return;
    uint64_t Va = (uint64_t)address;
    const uint64_t AccessType = IsWrite ? 1ULL : 0ULL;
    if (align > 1 && (Va & ((uint64_t)align - 1ULL)) != 0) {
        RaiseGuestExceptionFromHook(STATUS_DATATYPE_MISALIGNMENT, Va, AccessType);
        return;
    }
    constexpr uint64_t kMmUserProbeLimit = 0x7FFFFFFF0000ULL;
    if (Va == 0 || (Va + (uint64_t)len < Va) || (Va + (uint64_t)len > kMmUserProbeLimit)) {
        RaiseGuestExceptionFromHook(STATUS_ACCESS_VIOLATION_EX, Va, AccessType);
        return;
    }
    uc_engine* Uc = GetActiveEngineForCrt();
    if (!Uc)
        return;
    const uint32_t ReqPerm = IsWrite ? UC_PROT_WRITE : UC_PROT_READ;
    uint64_t EndVa = Va + (uint64_t)len - 1ULL;
    uint64_t PageStart = Va & ~0xFFFULL;
    uint64_t PageEnd = EndVa & ~0xFFFULL;
    uc_mem_region* Regions = nullptr;
    uint32_t RegionCount = 0;
    bool HasRegions = (uc_mem_regions(Uc, &Regions, &RegionCount) == UC_ERR_OK && Regions != nullptr);
    for (uint64_t Page = PageStart; Page <= PageEnd; Page += 0x1000ULL) {
        bool Permitted = false;
        if (HasRegions) {
            for (uint32_t I = 0; I < RegionCount; ++I) {
                if (Page >= Regions[I].begin && Page <= Regions[I].end) {
                    Permitted = ((Regions[I].perms & ReqPerm) == ReqPerm);
                    break;
                }
            }
        }
        if (Permitted && (UnicornMem::GetPageProtection(Page, UC_PROT_ALL) & ReqPerm) != ReqPerm) {
            Permitted = false;
        }
        if (Permitted && GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Page)) {
            Permitted = false;
        }
        if (!Permitted) {
            if (Regions) uc_free(Regions);
            uint64_t FaultVa = (Page == PageStart) ? Va : Page;
            RaiseGuestExceptionFromHook(STATUS_ACCESS_VIOLATION_EX, FaultVa, AccessType);
            return;
        }
    }
    if (Regions) uc_free(Regions);
}

void h_ProbeForRead(void* address, size_t len, ULONG align) {
    Logger::Log("{CYN}\tProbeForRead -> 0x%llx(len: %zu) align: %u{RESET}\n", (uint64_t)address, len, align);
    ValidateUserProbe(address, len, align, false);
}

void h_ProbeForWrite(void* address, size_t len, ULONG align) {
    Logger::Log("{CYN}\tProbeForWrite -> 0x%llx(len: %zu) align: %u{RESET}\n", (uint64_t)address, len, align);
    ValidateUserProbe(address, len, align, true);
}

int h__wcsnicmp(const wchar_t* Str1, const wchar_t* Str2, uint64_t Count) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _wcsnicmp(Host1, Host2, (size_t)Count);
}

int h__wcsicmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _wcsicmp(Host1, Host2);
}

int h__stricmp(const char* Str1, const char* Str2) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _stricmp(Host1, Host2);
}

int h__strnicmp(const char* Str1, const char* Str2, uint64_t Count) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _strnicmp(Host1, Host2, (size_t)Count);
}

size_t h_wcslen(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return 0;
    return wcslen(Host);
}

size_t h_strlen(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return 0;
    return strlen(Host);
}

wchar_t* h_wcsrchr(const wchar_t* Str, wchar_t Ch) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = wcsrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

wchar_t* h_wcschr(const wchar_t* Str, wchar_t Ch) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = wcschr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strrchr(const char* Str, int Ch) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = strrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (char*)((uint64_t)Str + Offset);
}

char* h_strchr(const char* Str, int Ch) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = strchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (char*)((uint64_t)Str + Offset);
}

int h_wcscmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return wcscmp(Host1, Host2);
}

int h_strcmp(const char* Str1, const char* Str2) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return strcmp(Host1, Host2);
}

int h_wcsncmp(const wchar_t* Str1, const wchar_t* Str2, size_t Count) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return wcsncmp(Host1, Host2, Count);
}

int h_strncmp(const char* Str1, const char* Str2, size_t Count) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return strncmp(Host1, Host2, Count);
}

wchar_t* h_wcsstr(const wchar_t* Str, const wchar_t* SubStr) {
    auto Host1 = Str ? UcPtr((wchar_t*)Str) : nullptr;
    auto Host2 = SubStr ? UcPtr((wchar_t*)SubStr) : nullptr;
    if (!Host1 || !Host2) return nullptr;
    auto Ret = wcsstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strstr(const char* Str, const char* SubStr) {
    auto Host1 = Str ? UcPtr((char*)Str) : nullptr;
    auto Host2 = SubStr ? UcPtr((char*)SubStr) : nullptr;
    if (!Host1 || !Host2) return nullptr;
    auto Ret = strstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (char*)((uint64_t)Str + Offset);
}

int h_towupper(int C) { return towupper((wint_t)C); }
int h_towlower(int C) { return towlower((wint_t)C); }
int h_toupper(int C) { return toupper(C); }
int h_tolower(int C) { return tolower(C); }

int h_atoi(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    return Host ? atoi(Host) : 0;
}

int h__wtoi(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    return Host ? _wtoi(Host) : 0;
}

int64_t h__atoi64(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    return Host ? _atoi64(Host) : 0;
}

int64_t h__wtoi64(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    return Host ? _wtoi64(Host) : 0;
}
