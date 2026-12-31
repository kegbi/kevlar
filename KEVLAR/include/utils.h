#pragma once
#include <locale>
#include <string>

FORCEINLINE std::wstring UtilWidestringFromString(const std::string& str) {
    std::wstring wret;
    wret.reserve(str.size());
    for (unsigned char c : str) {
        wret.push_back(static_cast<wchar_t>(c));
    }
    return wret;
}

FORCEINLINE std::string UtilStringFromWidestring(const std::wstring& str) {
    std::string ret;
    ret.reserve(str.size());
    for (wchar_t wc : str) {
        ret.push_back(static_cast<char>(wc & 0xFFu));
    }
    return ret;
}

FORCEINLINE VOID RtlInitUnicodeString(_Out_ PUNICODE_STRING DestinationString, _In_opt_ PCWSTR SourceString) {
    if (!DestinationString) return;
    if (SourceString) {
        size_t ByteLen = wcslen(SourceString) * sizeof(WCHAR);
        if (ByteLen > 0xFFFEu) ByteLen = 0xFFFEu;
        DestinationString->Length = (USHORT)ByteLen;
        DestinationString->MaximumLength = (USHORT)(ByteLen + sizeof(UNICODE_NULL));
        DestinationString->Buffer = (PWCH)malloc(DestinationString->MaximumLength);
        if (DestinationString->Buffer) {
            memcpy(DestinationString->Buffer, SourceString, ByteLen);
            DestinationString->Buffer[ByteLen / sizeof(WCHAR)] = L'\0';
        }
    } else {
        DestinationString->Length = 0;
        DestinationString->MaximumLength = 0;
        DestinationString->Buffer = nullptr;
    }
}

#ifndef InitializeListHead
#define InitializeListHead(ListHead) (\
     (ListHead)->Flink = (ListHead)->Blink = (ListHead))
#endif

#define IsListEmpty(ListHead) \
     ((ListHead)->Flink == (ListHead))

#define RemoveEntryList(Entry) {\
     PLIST_ENTRY _EX_Blink;\
     PLIST_ENTRY _EX_Flink;\
     _EX_Flink = (Entry)->Flink;\
     _EX_Blink = (Entry)->Blink;\
     _EX_Blink->Flink = _EX_Flink;\
     _EX_Flink->Blink = _EX_Blink;\
     }

FORCEINLINE PLIST_ENTRY RemoveHeadList(_Inout_ PLIST_ENTRY ListHead) {
    PLIST_ENTRY Entry = ListHead->Flink;
    RemoveEntryList(Entry);
    return Entry;
}

FORCEINLINE PLIST_ENTRY RemoveTailList(_Inout_ PLIST_ENTRY ListHead) {
    PLIST_ENTRY Entry = ListHead->Blink;
    RemoveEntryList(Entry);
    return Entry;
}



#define InsertTailList(ListHead,Entry) {\
     PLIST_ENTRY _EX_Blink;\
     PLIST_ENTRY _EX_ListHead;\
     _EX_ListHead = (ListHead);\
     _EX_Blink = _EX_ListHead->Blink;\
     (Entry)->Flink = _EX_ListHead;\
     (Entry)->Blink = _EX_Blink;\
     _EX_Blink->Flink = (Entry);\
     _EX_ListHead->Blink = (Entry);\
     }


#define InsertHeadList(ListHead,Entry) {\
     PLIST_ENTRY _EX_Flink;\
     PLIST_ENTRY _EX_ListHead;\
     _EX_ListHead = (ListHead);\
     _EX_Flink = _EX_ListHead->Flink;\
     (Entry)->Flink = _EX_Flink;\
     (Entry)->Blink = _EX_ListHead;\
     _EX_Flink->Blink = (Entry);\
     _EX_ListHead->Flink = (Entry);\
     }