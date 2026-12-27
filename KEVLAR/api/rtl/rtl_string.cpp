#include "include/common.h"
#include "rtl_string.h"
#include "host/providers/static_export_provider.h"
#include <cwctype>
#include <cstdlib>
#include <vector>

static uc_engine* GetActiveEngineForStr() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

NTSTATUS h_RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString) {
    auto HostDest = DestinationString ? UcPtr(DestinationString) : nullptr;
    if (!HostDest)
        return STATUS_SUCCESS;
    if (SourceString) {
        auto HostSrc = UcPtr((PWSTR)SourceString);
        size_t Chars = 0;
        if (HostSrc) {
            while (Chars < 0x7FFEu && HostSrc[Chars] != L'\0')
                ++Chars;
        }
        USHORT ByteLen = (USHORT)(Chars * sizeof(wchar_t));
        HostDest->Length = ByteLen;
        HostDest->MaximumLength = (ByteLen <= 0xFFFCu) ? (USHORT)(ByteLen + sizeof(wchar_t)) : 0xFFFEu;
        // CRITICAL: store guest VA, never HostSrc!
        HostDest->Buffer = (PWSTR)SourceString;
    } else {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlInitUnicodeStringEx(PUNICODE_STRING DestinationString, PCWSTR SourceString) {
    auto HostDest = DestinationString ? UcPtr(DestinationString) : nullptr;
    if (!HostDest)
        return STATUS_INVALID_PARAMETER;
    if (SourceString) {
        auto HostSrc = UcPtr((PWSTR)SourceString);
        if (!HostSrc)
            return STATUS_ACCESS_VIOLATION;
        size_t Chars = 0;
        while (HostSrc[Chars] != L'\0') {
            ++Chars;
            if (Chars > 0x7FFEu)
                return (NTSTATUS)0xC0000106; // STATUS_NAME_TOO_LONG
        }
        USHORT ByteLen = (USHORT)(Chars * sizeof(wchar_t));
        HostDest->Length = ByteLen;
        HostDest->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
        HostDest->Buffer = (PWSTR)SourceString;
    } else {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
    }
    return STATUS_SUCCESS;
}

void h_RtlInitAnsiString(STRING* DestinationString, const char* SourceString) {
    auto HostDest = DestinationString ? UcPtr(DestinationString) : nullptr;
    if (!HostDest)
        return;
    if (SourceString) {
        auto HostSrc = UcPtr((char*)SourceString);
        size_t Len = 0;
        if (HostSrc) {
            while (Len < 0xFFFEu && HostSrc[Len] != '\0')
                ++Len;
        }
        HostDest->Length = (USHORT)Len;
        HostDest->MaximumLength = (Len < 0xFFFFu) ? (USHORT)(Len + 1) : 0xFFFFu;
        HostDest->Buffer = (char*)SourceString;
    } else {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
    }
}

NTSTATUS h_RtlInitAnsiStringEx(STRING* DestinationString, const char* SourceString) {
    auto HostDest = DestinationString ? UcPtr(DestinationString) : nullptr;
    if (!HostDest)
        return STATUS_INVALID_PARAMETER;
    if (SourceString) {
        auto HostSrc = UcPtr((char*)SourceString);
        if (!HostSrc)
            return STATUS_ACCESS_VIOLATION;
        size_t Len = 0;
        while (HostSrc[Len] != '\0') {
            ++Len;
            if (Len > 0xFFFEu)
                return (NTSTATUS)0xC0000106; // STATUS_NAME_TOO_LONG
        }
        HostDest->Length = (USHORT)Len;
        HostDest->MaximumLength = (USHORT)(Len + 1);
        HostDest->Buffer = (char*)SourceString;
    } else {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
    }
    return STATUS_SUCCESS;
}

void h_RtlFreeAnsiString(STRING* AnsiString) {
    auto HostStr = AnsiString ? UcPtr(AnsiString) : nullptr;
    if (!HostStr)
        return;
    if (HostStr->Buffer && UnicornMem::IsTracked((uint64_t)HostStr->Buffer)) {
        UnicornMem::FreePool(GetActiveEngineForStr(), (uint64_t)HostStr->Buffer);
    }
    HostStr->Length = 0;
    HostStr->MaximumLength = 0;
    HostStr->Buffer = nullptr;
}

void h_RtlFreeOemString(STRING* OemString) {
    h_RtlFreeAnsiString(OemString);
}

NTSTATUS h_RtlDuplicateUnicodeString(int Flags, const UNICODE_STRING* Source, UNICODE_STRING* Destination) {
    auto HostSrc = Source ? UcPtr((UNICODE_STRING*)Source) : nullptr;
    auto HostDst = Destination ? UcPtr(Destination) : nullptr;

    if ((Flags & ~3) != 0 || !HostDst)
        return (NTSTATUS)0xC000000D;

    bool AddNul = (Flags & 1) != 0;
    bool AllocEmpty = (Flags & 2) != 0;

    if (AllocEmpty && !AddNul)
        return (NTSTATUS)0xC000000D;

    USHORT Length = 0;
    wchar_t* SrcBufHost = nullptr;
    if (HostSrc) {
        Length = HostSrc->Length;
        if (HostSrc->Buffer)
            SrcBufHost = UcPtr(HostSrc->Buffer);
    }

    if (AddNul && Length >= 0xFFFE)
        return (NTSTATUS)0xC0000106;

    USHORT MaxLen = AddNul ? (USHORT)(Length + 2) : Length;
    if (!AllocEmpty && !Length)
        MaxLen = 0;

    wchar_t* DstBufUc = nullptr;
    if (MaxLen) {
        uint64_t BufAddr = UnicornMem::AllocatePool(GetActiveEngineForStr(), MaxLen);
        if (!BufAddr)
            return (NTSTATUS)0xC0000017;
        DstBufUc = (wchar_t*)BufAddr;
        auto DstBufHost = (wchar_t*)UnicornMem::UcToHost(BufAddr);
        if (Length && SrcBufHost && DstBufHost)
            memcpy(DstBufHost, SrcBufHost, Length);
        if (AddNul && DstBufHost)
            DstBufHost[(unsigned)Length >> 1] = 0;
    }

    HostDst->MaximumLength = MaxLen;
    HostDst->Length = Length;
    HostDst->Buffer = DstBufUc;

    Logger::Log("{CYN}\tRtlDuplicateUnicodeString : %ls = 0{RESET}\n", SrcBufHost ? SrcBufHost : L"(null)");
    return STATUS_SUCCESS;
}

void h_RtlCopyUnicodeString(PUNICODE_STRING Dest, PUNICODE_STRING Src) {
    auto HostDest = Dest ? UcPtr(Dest) : nullptr;
    if (!HostDest)
        return;
    if (!Src) {
        HostDest->Length = 0;
        return;
    }
    auto HostSrc = UcPtr(Src);
    if (!HostSrc || HostDest->MaximumLength < sizeof(wchar_t) || !HostDest->Buffer) {
        HostDest->Length = 0;
        return;
    }
    auto HostSrcBuf = HostSrc->Buffer ? UcPtr(HostSrc->Buffer) : nullptr;
    auto HostDestBuf = UcPtr(HostDest->Buffer);
    if (!HostDestBuf || !HostSrcBuf) {
        HostDest->Length = 0;
        return;
    }
    USHORT MaxCopy = HostDest->MaximumLength & ~(USHORT)1u;
    USHORT CopyLen = HostSrc->Length & ~(USHORT)1u;
    if (CopyLen > MaxCopy)
        CopyLen = MaxCopy;
    if (CopyLen > 0)
        memcpy(HostDestBuf, HostSrcBuf, CopyLen);
    if (CopyLen + sizeof(wchar_t) <= HostDest->MaximumLength)
        HostDestBuf[CopyLen / sizeof(wchar_t)] = L'\0';
    HostDest->Length = CopyLen;
}

void h_RtlCopyString(STRING* Dest, const STRING* Src) {
    auto HostDest = Dest ? UcPtr(Dest) : nullptr;
    if (!HostDest)
        return;
    if (!Src) {
        HostDest->Length = 0;
        return;
    }
    auto HostSrc = UcPtr((STRING*)Src);
    if (!HostSrc || HostDest->MaximumLength == 0 || !HostDest->Buffer) {
        HostDest->Length = 0;
        return;
    }
    auto HostSrcBuf = HostSrc->Buffer ? UcPtr(HostSrc->Buffer) : nullptr;
    auto HostDestBuf = UcPtr(HostDest->Buffer);
    if (!HostDestBuf || !HostSrcBuf) {
        HostDest->Length = 0;
        return;
    }
    USHORT CopyLen = (HostSrc->Length < HostDest->MaximumLength) ? HostSrc->Length : HostDest->MaximumLength;
    if (CopyLen > 0)
        memcpy(HostDestBuf, HostSrcBuf, CopyLen);
    HostDest->Length = CopyLen;
}

BOOLEAN h_RtlEqualUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive) {
    auto HostStr1 = Str1 ? UcPtr(Str1) : nullptr;
    auto HostStr2 = Str2 ? UcPtr(Str2) : nullptr;
    if (!HostStr1 || !HostStr2)
        return (HostStr1 == HostStr2) ? TRUE : FALSE;
    UNICODE_STRING L1 = *HostStr1, L2 = *HostStr2;
    L1.Buffer = L1.Buffer ? UcPtr(L1.Buffer) : nullptr;
    L2.Buffer = L2.Buffer ? UcPtr(L2.Buffer) : nullptr;
    return (BOOLEAN)__NtRoutine("RtlEqualUnicodeString", &L1, &L2, CaseInsensitive);
}

BOOLEAN h_RtlEqualString(const STRING* Str1, const STRING* Str2, BOOLEAN CaseInsensitive) {
    return h_RtlCompareString(Str1, Str2, CaseInsensitive) == 0 ? TRUE : FALSE;
}

BOOLEAN h_RtlPrefixUnicodeString(const UNICODE_STRING* Str1, const UNICODE_STRING* Str2, BOOLEAN CaseInsensitive) {
    auto H1 = Str1 ? UcPtr((UNICODE_STRING*)Str1) : nullptr;
    auto H2 = Str2 ? UcPtr((UNICODE_STRING*)Str2) : nullptr;
    if (!H1 || !H2 || H2->Length < H1->Length)
        return FALSE;
    size_t Chars = H1->Length / sizeof(wchar_t);
    if (Chars == 0)
        return TRUE;
    const wchar_t* B1 = H1->Buffer ? UcPtr(H1->Buffer) : nullptr;
    const wchar_t* B2 = H2->Buffer ? UcPtr(H2->Buffer) : nullptr;
    if (!B1 || !B2)
        return FALSE;
    for (size_t I = 0; I < Chars; ++I) {
        wchar_t C1 = CaseInsensitive ? (wchar_t)towupper(B1[I]) : B1[I];
        wchar_t C2 = CaseInsensitive ? (wchar_t)towupper(B2[I]) : B2[I];
        if (C1 != C2)
            return FALSE;
    }
    return TRUE;
}

BOOLEAN h_RtlSuffixUnicodeString(const UNICODE_STRING* Str1, const UNICODE_STRING* Str2, BOOLEAN CaseInsensitive) {
    auto H1 = Str1 ? UcPtr((UNICODE_STRING*)Str1) : nullptr;
    auto H2 = Str2 ? UcPtr((UNICODE_STRING*)Str2) : nullptr;
    if (!H1 || !H2 || H2->Length < H1->Length)
        return FALSE;
    size_t Chars1 = H1->Length / sizeof(wchar_t);
    size_t Chars2 = H2->Length / sizeof(wchar_t);
    if (Chars1 == 0)
        return TRUE;
    const wchar_t* B1 = H1->Buffer ? UcPtr(H1->Buffer) : nullptr;
    const wchar_t* B2 = H2->Buffer ? UcPtr(H2->Buffer) : nullptr;
    if (!B1 || !B2)
        return FALSE;
    const wchar_t* Tail2 = B2 + (Chars2 - Chars1);
    for (size_t I = 0; I < Chars1; ++I) {
        wchar_t C1 = CaseInsensitive ? (wchar_t)towupper(B1[I]) : B1[I];
        wchar_t C2 = CaseInsensitive ? (wchar_t)towupper(Tail2[I]) : Tail2[I];
        if (C1 != C2)
            return FALSE;
    }
    return TRUE;
}

NTSTATUS h_RtlAppendUnicodeToString(PUNICODE_STRING Destination, PCWSTR Source) {
    auto HostDest = Destination ? UcPtr(Destination) : nullptr;
    if (!HostDest)
        return STATUS_INVALID_PARAMETER;
    if (!Source)
        return STATUS_SUCCESS;
    auto HostSrc = UcPtr((PWSTR)Source);
    if (!HostSrc)
        return STATUS_ACCESS_VIOLATION;
    size_t SrcBytes = wcslen(HostSrc) * sizeof(wchar_t);
    if ((size_t)HostDest->Length + SrcBytes > (size_t)HostDest->MaximumLength)
        return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
    auto HostDstBuf = HostDest->Buffer ? (uint8_t*)UcPtr(HostDest->Buffer) : nullptr;
    if (!HostDstBuf && SrcBytes > 0)
        return STATUS_INVALID_PARAMETER;
    if (SrcBytes > 0)
        memcpy(HostDstBuf + HostDest->Length, HostSrc, SrcBytes);
    HostDest->Length = (USHORT)(HostDest->Length + SrcBytes);
    if ((size_t)HostDest->Length + sizeof(wchar_t) <= (size_t)HostDest->MaximumLength && HostDstBuf)
        *(wchar_t*)(HostDstBuf + HostDest->Length) = L'\0';
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlAppendUnicodeStringToString(PUNICODE_STRING Destination, const UNICODE_STRING* Source) {
    auto HostDest = Destination ? UcPtr(Destination) : nullptr;
    auto HostSrc = Source ? UcPtr((UNICODE_STRING*)Source) : nullptr;
    if (!HostDest || !HostSrc)
        return STATUS_INVALID_PARAMETER;
    if (HostSrc->Length == 0)
        return STATUS_SUCCESS;
    if ((size_t)HostDest->Length + (size_t)HostSrc->Length > (size_t)HostDest->MaximumLength)
        return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
    auto HostDstBuf = HostDest->Buffer ? (uint8_t*)UcPtr(HostDest->Buffer) : nullptr;
    auto HostSrcBuf = HostSrc->Buffer ? (const uint8_t*)UcPtr(HostSrc->Buffer) : nullptr;
    if (!HostDstBuf || !HostSrcBuf)
        return STATUS_INVALID_PARAMETER;
    memcpy(HostDstBuf + HostDest->Length, HostSrcBuf, HostSrc->Length);
    HostDest->Length = (USHORT)(HostDest->Length + HostSrc->Length);
    if ((size_t)HostDest->Length + sizeof(wchar_t) <= (size_t)HostDest->MaximumLength)
        *(wchar_t*)(HostDstBuf + HostDest->Length) = L'\0';
    return STATUS_SUCCESS;
}

static NTSTATUS TransformCaseUnicodeString(PUNICODE_STRING DestinationString, const UNICODE_STRING* SourceString, BOOLEAN AllocateDestinationString, bool Upcase) {
    auto HostDst = DestinationString ? UcPtr(DestinationString) : nullptr;
    auto HostSrc = SourceString ? UcPtr((UNICODE_STRING*)SourceString) : nullptr;
    if (!HostDst || !HostSrc)
        return STATUS_INVALID_PARAMETER;
    const wchar_t* SrcBuf = HostSrc->Buffer ? UcPtr(HostSrc->Buffer) : nullptr;
    USHORT ByteLen = HostSrc->Length & ~(USHORT)1u;
    if (ByteLen > 0 && !SrcBuf)
        return STATUS_INVALID_PARAMETER;

    wchar_t* DstBufHost = nullptr;
    if (AllocateDestinationString) {
        USHORT AllocBytes = (ByteLen <= 0xFFFCu) ? (USHORT)(ByteLen + sizeof(wchar_t)) : 0xFFFEu;
        uint64_t PoolUc = UnicornMem::AllocatePool(GetActiveEngineForStr(), AllocBytes);
        if (!PoolUc)
            return (NTSTATUS)0xC0000017;
        DstBufHost = (wchar_t*)UnicornMem::UcToHost(PoolUc);
        HostDst->Buffer = (PWSTR)PoolUc;
        HostDst->MaximumLength = AllocBytes;
    } else {
        if (HostDst->MaximumLength < ByteLen)
            return (NTSTATUS)0x80000005; // STATUS_BUFFER_OVERFLOW
        DstBufHost = HostDst->Buffer ? UcPtr(HostDst->Buffer) : nullptr;
    }

    size_t Chars = ByteLen / sizeof(wchar_t);
    if (DstBufHost && SrcBuf) {
        for (size_t I = 0; I < Chars; ++I) {
            DstBufHost[I] = Upcase ? (wchar_t)towupper(SrcBuf[I]) : (wchar_t)towlower(SrcBuf[I]);
        }
        if (HostDst->MaximumLength >= ByteLen + sizeof(wchar_t))
            DstBufHost[Chars] = L'\0';
    }
    HostDst->Length = ByteLen;
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlUpcaseUnicodeString(PUNICODE_STRING DestinationString, const UNICODE_STRING* SourceString, BOOLEAN AllocateDestinationString) {
    return TransformCaseUnicodeString(DestinationString, SourceString, AllocateDestinationString, true);
}

NTSTATUS h_RtlDowncaseUnicodeString(PUNICODE_STRING DestinationString, const UNICODE_STRING* SourceString, BOOLEAN AllocateDestinationString) {
    return TransformCaseUnicodeString(DestinationString, SourceString, AllocateDestinationString, false);
}

WCHAR h_RtlUpcaseUnicodeChar(WCHAR SourceCharacter) { return (WCHAR)towupper(SourceCharacter); }
WCHAR h_RtlDowncaseUnicodeChar(WCHAR SourceCharacter) { return (WCHAR)towlower(SourceCharacter); }

LONG h_RtlCompareUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive) {
    auto HostStr1 = Str1 ? UcPtr(Str1) : nullptr;
    auto HostStr2 = Str2 ? UcPtr(Str2) : nullptr;
    if (!HostStr1 || !HostStr2)
        return (HostStr1 == HostStr2) ? 0 : (HostStr1 ? 1 : -1);
    UNICODE_STRING L1 = *HostStr1, L2 = *HostStr2;
    L1.Buffer = L1.Buffer ? UcPtr(L1.Buffer) : nullptr;
    L2.Buffer = L2.Buffer ? UcPtr(L2.Buffer) : nullptr;
    return (LONG)__NtRoutine("RtlCompareUnicodeString", &L1, &L2, CaseInsensitive);
}

void h_RtlFreeUnicodeString(PUNICODE_STRING UnicodeString) {
    auto HostStr = UnicodeString ? UcPtr(UnicodeString) : nullptr;
    if (!HostStr)
        return;
    if (HostStr->Buffer && UnicornMem::IsTracked((uint64_t)HostStr->Buffer)) {
        UnicornMem::FreePool(GetActiveEngineForStr(), (uint64_t)HostStr->Buffer);
    }
    HostStr->Buffer = nullptr;
    HostStr->Length = 0;
    HostStr->MaximumLength = 0;
}

LONG h_RtlCompareString(const STRING* String1, const STRING* String2, BOOLEAN CaseInSensitive) {
    auto HostStr1 = String1 ? UcPtr((STRING*)String1) : nullptr;
    auto HostStr2 = String2 ? UcPtr((STRING*)String2) : nullptr;
    if (!HostStr1 || !HostStr2)
        return (HostStr1 == HostStr2) ? 0 : (HostStr1 ? 1 : -1);
    STRING LocalStr1 = *HostStr1;
    STRING LocalStr2 = *HostStr2;
    LocalStr1.Buffer = LocalStr1.Buffer ? UcPtr(LocalStr1.Buffer) : nullptr;
    LocalStr2.Buffer = LocalStr2.Buffer ? UcPtr(LocalStr2.Buffer) : nullptr;
    return (LONG)__NtRoutine("RtlCompareString", &LocalStr1, &LocalStr2, CaseInSensitive);
}

static UINT GetVirtualAnsiCodePage() { return NlsAnsiCodePage ? (UINT)NlsAnsiCodePage : 1252u; }
static UINT GetVirtualOemCodePage()  { return NlsOemCodePage ? (UINT)NlsOemCodePage : 437u; }

NTSTATUS h_RtlAnsiStringToUnicodeString(PUNICODE_STRING Dest, STRING* Src, BOOLEAN AllocDest) {
    auto HostDest = Dest ? UcPtr(Dest) : nullptr;
    auto HostSrc = Src ? UcPtr(Src) : nullptr;
    if (!HostDest || !HostSrc)
        return STATUS_INVALID_PARAMETER;
    STRING LocalSrc = *HostSrc;
    LocalSrc.Buffer = LocalSrc.Buffer ? UcPtr(LocalSrc.Buffer) : nullptr;
    USHORT NeededBytes = (USHORT)((LocalSrc.Length + 1) * sizeof(wchar_t));
    wchar_t* BufHost = nullptr;
    if (AllocDest) {
        uint64_t BufUc = UnicornMem::AllocatePool(GetActiveEngineForStr(), NeededBytes);
        if (!BufUc)
            return (NTSTATUS)0xC0000017;
        BufHost = (wchar_t*)UnicornMem::UcToHost(BufUc);
        HostDest->Buffer = (wchar_t*)BufUc;
        HostDest->MaximumLength = NeededBytes;
    } else {
        if (HostDest->MaximumLength < LocalSrc.Length * sizeof(wchar_t))
            return (NTSTATUS)0x80000005;
        BufHost = HostDest->Buffer ? UcPtr(HostDest->Buffer) : nullptr;
    }
    if (BufHost) {
        int Len = (LocalSrc.Buffer && LocalSrc.Length > 0)
            ? MultiByteToWideChar(GetVirtualAnsiCodePage(), 0, LocalSrc.Buffer, LocalSrc.Length, BufHost, HostDest->MaximumLength / sizeof(wchar_t))
            : 0;
        if (Len < 0) Len = 0;
        if ((USHORT)((Len + 1) * sizeof(wchar_t)) <= HostDest->MaximumLength)
            BufHost[Len] = L'\0';
        HostDest->Length = (USHORT)(Len * sizeof(wchar_t));
    }
    return STATUS_SUCCESS;
}

static NTSTATUS UnicodeToCodePageString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest, UINT CodePage, bool Upcase) {
    auto HostDest = Dest ? UcPtr(Dest) : nullptr;
    auto HostSrc = Src ? UcPtr(Src) : nullptr;
    if (!HostDest || !HostSrc)
        return STATUS_INVALID_PARAMETER;
    UNICODE_STRING LocalSrc = *HostSrc;
    LocalSrc.Buffer = LocalSrc.Buffer ? UcPtr(LocalSrc.Buffer) : nullptr;
    int WChars = LocalSrc.Length / sizeof(wchar_t);
    std::vector<wchar_t> UpperBuf;
    const wchar_t* ConvSrc = LocalSrc.Buffer;
    if (Upcase && ConvSrc && WChars > 0) {
        static auto pRtlUpcase = (WCHAR(NTAPI*)(WCHAR))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlUpcaseUnicodeChar");
        UpperBuf.resize((size_t)WChars);
        for (int I = 0; I < WChars; ++I)
            UpperBuf[(size_t)I] = pRtlUpcase ? pRtlUpcase(ConvSrc[I]) : (wchar_t)towupper(ConvSrc[I]);
        ConvSrc = UpperBuf.data();
    }
    int ReqMb = (ConvSrc && WChars > 0)
        ? WideCharToMultiByte(CodePage, 0, ConvSrc, WChars, nullptr, 0, nullptr, nullptr)
        : 0;
    if (ReqMb < 0) ReqMb = 0;
    USHORT DestLen = (USHORT)(ReqMb + 1);
    char* BufHost = nullptr;
    if (AllocDest) {
        uint64_t BufUc = UnicornMem::AllocatePool(GetActiveEngineForStr(), DestLen);
        if (!BufUc)
            return (NTSTATUS)0xC0000017;
        BufHost = (char*)UnicornMem::UcToHost(BufUc);
        HostDest->Buffer = (char*)BufUc;
        HostDest->MaximumLength = DestLen;
    } else {
        if (HostDest->MaximumLength < (USHORT)ReqMb)
            return (NTSTATUS)0x80000005;
        BufHost = HostDest->Buffer ? UcPtr(HostDest->Buffer) : nullptr;
    }
    if (BufHost) {
        int Len = (ConvSrc && WChars > 0)
            ? WideCharToMultiByte(CodePage, 0, ConvSrc, WChars, BufHost, HostDest->MaximumLength, nullptr, nullptr)
            : 0;
        if (Len < 0) Len = 0;
        if (Len < HostDest->MaximumLength)
            BufHost[Len] = '\0';
        HostDest->Length = (USHORT)Len;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlUnicodeStringToAnsiString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest) {
    return UnicodeToCodePageString(Dest, Src, AllocDest, GetVirtualAnsiCodePage(), false);
}

NTSTATUS h_RtlUnicodeStringToOemString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest) {
    return UnicodeToCodePageString(Dest, Src, AllocDest, GetVirtualOemCodePage(), false);
}

NTSTATUS h_RtlUpcaseUnicodeStringToOemString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest) {
    return UnicodeToCodePageString(Dest, Src, AllocDest, GetVirtualOemCodePage(), true);
}

ULONG h_RtlAnsiStringToUnicodeSize(const STRING* AnsiString) {
    auto Host = AnsiString ? UcPtr((STRING*)AnsiString) : nullptr;
    return Host ? (ULONG)((Host->Length + 1) * sizeof(wchar_t)) : sizeof(wchar_t);
}

ULONG h_RtlUnicodeStringToAnsiSize(const UNICODE_STRING* UnicodeString) {
    auto Host = UnicodeString ? UcPtr((UNICODE_STRING*)UnicodeString) : nullptr;
    return Host ? (ULONG)(Host->Length / sizeof(wchar_t) + 1) : 1;
}

NTSTATUS h_RtlMultiByteToUnicodeN(PWCH UnicodeString, ULONG MaxBytesInUnicodeString, PULONG BytesInUnicodeString, const CHAR* MultiByteString,
    ULONG BytesInMultiByteString) {
    auto HostUni = UnicodeString ? UcPtr(UnicodeString) : nullptr;
    auto HostBytesOut = BytesInUnicodeString ? UcPtr(BytesInUnicodeString) : nullptr;
    auto HostMb = MultiByteString ? UcPtr((CHAR*)MultiByteString) : nullptr;
    return __NtRoutine("RtlMultiByteToUnicodeN", HostUni, MaxBytesInUnicodeString, HostBytesOut, HostMb, BytesInMultiByteString);
}

NTSTATUS h_RtlUTF8ToUnicodeN(PWSTR UnicodeStringDestination, ULONG UnicodeStringMaxByteCount,
    PULONG UnicodeStringActualByteCount, PCCH UTF8StringSource, ULONG UTF8StringByteCount) {
    auto HostDest = UnicodeStringDestination ? UcPtr(UnicodeStringDestination) : nullptr;
    auto HostActualOut = UnicodeStringActualByteCount ? UcPtr(UnicodeStringActualByteCount) : nullptr;
    auto HostSrc = UTF8StringSource ? UcPtr((PCCH)UTF8StringSource) : nullptr;
    if (UTF8StringByteCount > 0 && !HostSrc)
        return (NTSTATUS)0xC000000D;
    return __NtRoutine("RtlUTF8ToUnicodeN", HostDest, UnicodeStringMaxByteCount, HostActualOut, HostSrc, UTF8StringByteCount);
}

NTSTATUS h_RtlUnicodeToUTF8N(PCHAR UTF8StringDestination, ULONG UTF8StringMaxByteCount,
    PULONG UTF8StringActualByteCount, PCWCH UnicodeStringSource, ULONG UnicodeStringByteCount) {
    auto HostDest = UTF8StringDestination ? UcPtr(UTF8StringDestination) : nullptr;
    auto HostActualOut = UTF8StringActualByteCount ? UcPtr(UTF8StringActualByteCount) : nullptr;
    auto HostSrc = UnicodeStringSource ? UcPtr((PCWCH)UnicodeStringSource) : nullptr;
    if (UnicodeStringByteCount > 0 && !HostSrc)
        return (NTSTATUS)0xC000000D;
    return __NtRoutine("RtlUnicodeToUTF8N", HostDest, UTF8StringMaxByteCount, HostActualOut, HostSrc, UnicodeStringByteCount);
}

NTSTATUS h_RtlUnicodeToMultiByteN(PCHAR MultiByteString, ULONG MaxBytesInMultiByteString,
    PULONG BytesInMultiByteString, PCWCH UnicodeString, ULONG BytesInUnicodeString) {
    auto HostDest = MultiByteString ? UcPtr(MultiByteString) : nullptr;
    auto HostActualOut = BytesInMultiByteString ? UcPtr(BytesInMultiByteString) : nullptr;
    auto HostSrc = UnicodeString ? UcPtr((PCWCH)UnicodeString) : nullptr;
    if (BytesInUnicodeString > 0 && !HostSrc)
        return (NTSTATUS)0xC000000D;
    return __NtRoutine("RtlUnicodeToMultiByteN", HostDest, MaxBytesInMultiByteString, HostActualOut, HostSrc, BytesInUnicodeString);
}

NTSTATUS h_RtlIntegerToUnicodeString(ULONG Value, ULONG Base, PUNICODE_STRING String) {
    auto HostStr = String ? UcPtr(String) : nullptr;
    if (!HostStr || !HostStr->Buffer || HostStr->MaximumLength == 0)
        return (NTSTATUS)0xC000000D;
    UNICODE_STRING LocalStr = *HostStr;
    LocalStr.Buffer = UcPtr(LocalStr.Buffer);
    if (!LocalStr.Buffer)
        return (NTSTATUS)0xC000000D;
    NTSTATUS Ret = __NtRoutine("RtlIntegerToUnicodeString", Value, Base, &LocalStr);
    HostStr->Length = LocalStr.Length;
    return Ret;
}

NTSTATUS h_RtlInt64ToUnicodeString(ULONGLONG Value, ULONG Base, PUNICODE_STRING String) {
    auto HostStr = String ? UcPtr(String) : nullptr;
    if (!HostStr || !HostStr->Buffer || HostStr->MaximumLength == 0)
        return (NTSTATUS)0xC000000D;
    UNICODE_STRING LocalStr = *HostStr;
    LocalStr.Buffer = UcPtr(LocalStr.Buffer);
    if (!LocalStr.Buffer)
        return (NTSTATUS)0xC000000D;
    NTSTATUS Ret = __NtRoutine("RtlInt64ToUnicodeString", Value, Base, &LocalStr);
    HostStr->Length = LocalStr.Length;
    return Ret;
}

NTSTATUS h_RtlUnicodeStringToInteger(const UNICODE_STRING* String, ULONG Base, PULONG Value) {
    auto HostStr = String ? UcPtr((UNICODE_STRING*)String) : nullptr;
    auto HostVal = Value ? UcPtr(Value) : nullptr;
    if (!HostStr || !HostVal)
        return STATUS_INVALID_PARAMETER;
    UNICODE_STRING LocalStr = *HostStr;
    LocalStr.Buffer = LocalStr.Buffer ? UcPtr(LocalStr.Buffer) : nullptr;
    return __NtRoutine("RtlUnicodeStringToInteger", &LocalStr, Base, HostVal);
}

NTSTATUS h_RtlCharToInteger(const char* String, ULONG Base, PULONG Value) {
    auto HostStr = String ? UcPtr((char*)String) : nullptr;
    auto HostVal = Value ? UcPtr(Value) : nullptr;
    if (!HostStr || !HostVal)
        return STATUS_INVALID_PARAMETER;
    return __NtRoutine("RtlCharToInteger", HostStr, Base, HostVal);
}
