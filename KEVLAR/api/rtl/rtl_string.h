#pragma once
#include "include/common.h"

NTSTATUS h_RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
NTSTATUS h_RtlInitUnicodeStringEx(PUNICODE_STRING DestinationString, PCWSTR SourceString);
void h_RtlInitAnsiString(STRING* DestinationString, const char* SourceString);
NTSTATUS h_RtlInitAnsiStringEx(STRING* DestinationString, const char* SourceString);
void h_RtlFreeAnsiString(STRING* AnsiString);
void h_RtlFreeOemString(STRING* OemString);
NTSTATUS h_RtlDuplicateUnicodeString(int add_nul, const UNICODE_STRING* source, UNICODE_STRING* destination);
void h_RtlCopyUnicodeString(PUNICODE_STRING Dest, PUNICODE_STRING Src);
void h_RtlCopyString(STRING* Dest, const STRING* Src);
BOOLEAN h_RtlEqualUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive);
BOOLEAN h_RtlEqualString(const STRING* Str1, const STRING* Str2, BOOLEAN CaseInsensitive);
BOOLEAN h_RtlPrefixUnicodeString(const UNICODE_STRING* Str1, const UNICODE_STRING* Str2, BOOLEAN CaseInsensitive);
BOOLEAN h_RtlSuffixUnicodeString(const UNICODE_STRING* Str1, const UNICODE_STRING* Str2, BOOLEAN CaseInsensitive);
NTSTATUS h_RtlAppendUnicodeToString(PUNICODE_STRING Destination, PCWSTR Source);
NTSTATUS h_RtlAppendUnicodeStringToString(PUNICODE_STRING Destination, const UNICODE_STRING* Source);
NTSTATUS h_RtlUpcaseUnicodeString(PUNICODE_STRING DestinationString, const UNICODE_STRING* SourceString, BOOLEAN AllocateDestinationString);
NTSTATUS h_RtlDowncaseUnicodeString(PUNICODE_STRING DestinationString, const UNICODE_STRING* SourceString, BOOLEAN AllocateDestinationString);
WCHAR h_RtlUpcaseUnicodeChar(WCHAR SourceCharacter);
WCHAR h_RtlDowncaseUnicodeChar(WCHAR SourceCharacter);
LONG h_RtlCompareUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive);
void h_RtlFreeUnicodeString(PUNICODE_STRING UnicodeString);
LONG h_RtlCompareString(const STRING* String1, const STRING* String2, BOOLEAN CaseInSensitive);
NTSTATUS h_RtlAnsiStringToUnicodeString(PUNICODE_STRING Dest, STRING* Src, BOOLEAN AllocDest);
NTSTATUS h_RtlUnicodeStringToAnsiString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest);
NTSTATUS h_RtlUnicodeStringToOemString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest);
NTSTATUS h_RtlUpcaseUnicodeStringToOemString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest);
ULONG h_RtlAnsiStringToUnicodeSize(const STRING* AnsiString);
ULONG h_RtlUnicodeStringToAnsiSize(const UNICODE_STRING* UnicodeString);
NTSTATUS h_RtlMultiByteToUnicodeN(PWCH UnicodeString, ULONG MaxBytesInUnicodeString, PULONG BytesInUnicodeString, const CHAR* MultiByteString, ULONG BytesInMultiByteString);
NTSTATUS h_RtlUTF8ToUnicodeN(PWSTR UnicodeStringDestination, ULONG UnicodeStringMaxByteCount, PULONG UnicodeStringActualByteCount, PCCH UTF8StringSource, ULONG UTF8StringByteCount);
NTSTATUS h_RtlUnicodeToUTF8N(PCHAR UTF8StringDestination, ULONG UTF8StringMaxByteCount, PULONG UTF8StringActualByteCount, PCWCH UnicodeStringSource, ULONG UnicodeStringByteCount);
NTSTATUS h_RtlUnicodeToMultiByteN(PCHAR MultiByteString, ULONG MaxBytesInMultiByteString, PULONG BytesInMultiByteString, PCWCH UnicodeString, ULONG BytesInUnicodeString);
NTSTATUS h_RtlIntegerToUnicodeString(ULONG Value, ULONG Base, PUNICODE_STRING String);
NTSTATUS h_RtlInt64ToUnicodeString(ULONGLONG Value, ULONG Base, PUNICODE_STRING String);
NTSTATUS h_RtlUnicodeStringToInteger(const UNICODE_STRING* String, ULONG Base, PULONG Value);
NTSTATUS h_RtlCharToInteger(const char* String, ULONG Base, PULONG Value);
