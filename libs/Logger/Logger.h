#pragma once

#include <string>

#ifdef _MSC_VER
#include <sal.h>
#define KEVLAR_PRINTF_FMT _Printf_format_string_
#else
#define KEVLAR_PRINTF_FMT
#endif

enum class LogColor {
    Default = 7,
    Red = 12,
    Green = 10,
    Yellow = 14,
    Cyan = 11,
    Magenta = 13,
    Blue = 9,
    White = 15,
    Gray = 8,
};

class Logger {
public:
    static void Log(KEVLAR_PRINTF_FMT const char* format, ...);
    static void Log(KEVLAR_PRINTF_FMT wchar_t* format, ...);
    static void Log(LogColor color, KEVLAR_PRINTF_FMT const char* format, ...);
    static bool InitFile(const char* Path);
    static bool EnablePerThreadFiles(const char* FolderPath);
    static void MarkThreadStart(const char* Reason = nullptr);
    static void MarkThreadEnd(const char* Reason = nullptr);
    static void CloseFile();
};
