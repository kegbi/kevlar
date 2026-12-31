#include "Logger.h"
#include <windows.h>
#include <mutex>
#include <cstdarg>
#include <cstring>
#include <cstdio>
#include <string>
#include <string_view>
#include <unordered_map>
#include <filesystem>
#include <atomic>

struct ColorTag {
    std::string_view Tag;
    WORD Attr;
};
static constexpr ColorTag kColorTags[] = {
    { "{RED}", 12 },
    { "{GRN}", 10 },
    { "{YEL}", 14 },
    { "{CYN}", 11 },
    { "{MAG}", 13 },
    { "{BLU}", 9 },
    { "{WHT}", 15 },
    { "{GRY}", 8 },
    { "{RESET}", 7 },
};

static HANDLE hConsole = INVALID_HANDLE_VALUE;
static bool gConsoleChecked = false;
static bool gConsoleIsTty = false;
static WORD gCurrentAttr = 7;
static FILE* hLogFile = nullptr;
static std::mutex logMutex;
static bool gPerThreadEnabled = false;
static std::string gPerThreadFolder;
static uint32_t gNextThreadIndex = 1;
static std::atomic<uint64_t> gThreadLogEpoch{ 1 };
static uint32_t gLinesSinceFlush = 0;
static ULONGLONG gLastFlushTick = 0;

struct ThreadLogFile {
    uint32_t Index = 0;
    bool Started = false;
    FILE* File = nullptr;
};

static std::unordered_map<DWORD, ThreadLogFile> gThreadLogs;
static thread_local ThreadLogFile* tCachedThreadLog = nullptr;
static thread_local uint64_t tCachedThreadLogEpoch = 0;

static void EnsureConsole() {
    if (!gConsoleChecked) {
        gConsoleChecked = true;
        hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        gConsoleIsTty = (hConsole != INVALID_HANDLE_VALUE && hConsole != nullptr && GetConsoleMode(hConsole, &mode) != 0);
    }
}

static void SetColor(WORD attr) {
    EnsureConsole();
    if (!gConsoleIsTty || gCurrentAttr == attr) return;
    gCurrentAttr = attr;
    SetConsoleTextAttribute(hConsole, attr);
}

static void ResetColor() { SetColor(7); }

static const ColorTag* MatchColorTag(const char* s) {
    if (*s != '{') return nullptr;
    for (const auto& ct : kColorTags) {
        if (strncmp(s, ct.Tag.data(), ct.Tag.size()) == 0) {
            return &ct;
        }
    }
    return nullptr;
}

static size_t StripColorTagsLen(const char* src, char* dst, size_t dstSize, bool& outHasRed) {
    size_t j = 0;
    outHasRed = false;
    while (*src && j + 1 < dstSize) {
        if (const auto* ct = MatchColorTag(src)) {
            if (ct->Attr == 12) outHasRed = true;
            src += ct->Tag.size();
        } else {
            dst[j++] = *src++;
        }
    }
    dst[j] = '\0';
    return j;
}

static void PrintColored(const char* s) {
    EnsureConsole();
    const char* runStart = s;
    while (*s) {
        if (const auto* ct = MatchColorTag(s)) {
            if (s > runStart) {
                fwrite(runStart, 1, static_cast<size_t>(s - runStart), stdout);
            }
            SetColor(ct->Attr);
            s += ct->Tag.size();
            runStart = s;
        } else {
            ++s;
        }
    }
    if (s > runStart) {
        fwrite(runStart, 1, static_cast<size_t>(s - runStart), stdout);
    }
}

static void BuildTimestamp(char* Out, size_t OutSize) {
    SYSTEMTIME St;
    GetLocalTime(&St);
    snprintf(Out, OutSize, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
        St.wYear, St.wMonth, St.wDay, St.wHour, St.wMinute, St.wSecond, St.wMilliseconds);
}

static ThreadLogFile* GetOrCreateThreadLogLocked(DWORD Tid) {
    if (!gPerThreadEnabled || gPerThreadFolder.empty()) return nullptr;

    auto It = gThreadLogs.find(Tid);
    if (It != gThreadLogs.end()) return &It->second;

    ThreadLogFile Entry;
    Entry.Index = gNextThreadIndex++;

    std::string ThreadPath = gPerThreadFolder + "\\thread" + std::to_string(Entry.Index) + ".txt";
    fopen_s(&Entry.File, ThreadPath.c_str(), "a");

    if (Entry.File) {
        setvbuf(Entry.File, nullptr, _IOFBF, 65536);
        char Ts[64] = {};
        BuildTimestamp(Ts, sizeof(Ts));
        fprintf(Entry.File, "=== THREAD LOG OPENED %s host_tid=%lu file_index=%u ===\n", Ts, (unsigned long)Tid, Entry.Index);
        fflush(Entry.File);
    }

    auto Inserted = gThreadLogs.emplace(Tid, Entry);
    return &Inserted.first->second;
}

static ThreadLogFile* EnsureThreadStartLocked(DWORD Tid, const char* Reason) {
    auto T = GetOrCreateThreadLogLocked(Tid);
    if (!T || !T->File || T->Started) return T;

    char Ts[64] = {};
    BuildTimestamp(Ts, sizeof(Ts));
    fprintf(T->File, "[THREAD START] ts=%s host_tid=%lu", Ts, (unsigned long)Tid);
    if (Reason && Reason[0]) fprintf(T->File, " reason=%s", Reason);
    fprintf(T->File, "\n");
    fflush(T->File);
    T->Started = true;
    return T;
}

static void WriteThreadLogLocked(const char* CleanLine, size_t CleanLen, bool ForceFlush) {
    if (!gPerThreadEnabled || !CleanLine || CleanLen == 0) return;
    const uint64_t Ep = gThreadLogEpoch.load(std::memory_order_acquire);
    ThreadLogFile* T = tCachedThreadLog;
    if (!T || tCachedThreadLogEpoch != Ep) {
        DWORD Tid = GetCurrentThreadId();
        T = EnsureThreadStartLocked(Tid, "first_log");
        tCachedThreadLog = T;
        tCachedThreadLogEpoch = Ep;
    } else if (!T->Started && T->File) {
        T = EnsureThreadStartLocked(GetCurrentThreadId(), "first_log");
    }
    if (!T || !T->File) return;
    fwrite(CleanLine, 1, CleanLen, T->File);
    if (ForceFlush) fflush(T->File);
}

static void MarkThreadEndLocked(DWORD Tid, const char* Reason) {
    auto T = GetOrCreateThreadLogLocked(Tid);
    if (!T || !T->File) return;
    if (!T->Started) EnsureThreadStartLocked(Tid, "implicit_before_end");

    char Ts[64] = {};
    BuildTimestamp(Ts, sizeof(Ts));
    fprintf(T->File, "[THREAD END] ts=%s host_tid=%lu", Ts, (unsigned long)Tid);
    if (Reason && Reason[0]) fprintf(T->File, " reason=%s", Reason);
    fprintf(T->File, "\n");
    fflush(T->File);
}

bool Logger::InitFile(const char* Path) {
    std::lock_guard<std::mutex> guard(logMutex);
    if (hLogFile) {
        fclose(hLogFile);
        hLogFile = nullptr;
    }
    fopen_s(&hLogFile, Path, "a");
    if (hLogFile) {
        setvbuf(hLogFile, nullptr, _IOFBF, 65536);
        SYSTEMTIME st;
        GetLocalTime(&st);
        fprintf(hLogFile, "\n=== KEVLAR Log Started %04d-%02d-%02d %02d:%02d:%02d ===\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        fflush(hLogFile);
        return true;
    }
    return false;
}

bool Logger::EnablePerThreadFiles(const char* FolderPath) {
    std::lock_guard<std::mutex> guard(logMutex);
    if (!FolderPath || !FolderPath[0]) return false;

    std::filesystem::create_directories(FolderPath);
    gPerThreadFolder = FolderPath;
    gPerThreadEnabled = true;

    for (auto& Kv : gThreadLogs) {
        if (Kv.second.File) {
            fclose(Kv.second.File);
            Kv.second.File = nullptr;
        }
    }
    gThreadLogs.clear();
    gNextThreadIndex = 1;
    gThreadLogEpoch.fetch_add(1, std::memory_order_release);
    return true;
}

void Logger::MarkThreadStart(const char* Reason) {
    std::lock_guard<std::mutex> guard(logMutex);
    if (!gPerThreadEnabled) return;
    EnsureThreadStartLocked(GetCurrentThreadId(), Reason ? Reason : "manual");
}

void Logger::MarkThreadEnd(const char* Reason) {
    std::lock_guard<std::mutex> guard(logMutex);
    if (!gPerThreadEnabled) return;
    MarkThreadEndLocked(GetCurrentThreadId(), Reason ? Reason : "manual");
}

void Logger::CloseFile() {
    std::lock_guard<std::mutex> guard(logMutex);

    if (gPerThreadEnabled) {
        for (auto& Kv : gThreadLogs) {
            auto Tid = Kv.first;
            auto& T = Kv.second;
            if (!T.File) continue;
            if (T.Started) {
                char Ts[64] = {};
                BuildTimestamp(Ts, sizeof(Ts));
                fprintf(T.File, "[THREAD END] ts=%s host_tid=%lu reason=logger_close\n", Ts, (unsigned long)Tid);
            }
            fclose(T.File);
            T.File = nullptr;
        }
        gThreadLogs.clear();
        gThreadLogEpoch.fetch_add(1, std::memory_order_release);
    }

    if (hLogFile) {
        fclose(hLogFile);
        hLogFile = nullptr;
    }
    fflush(stdout);
}

static void EmitFormattedLog(bool hasColor, WORD colorAttr, const char* msg, size_t rawLen) {
    if (!msg || rawLen == 0)
        return;
    std::lock_guard<std::mutex> guard(logMutex);
    EnsureConsole();

    const bool needStrip = (!gConsoleIsTty || hLogFile || gPerThreadEnabled);
    char cleanStack[4096];
    std::string cleanDyn;
    const char* cleanPtr = msg;
    size_t cleanLen = rawLen;
    bool hasRed = (hasColor && colorAttr == 12);

    if (needStrip) {
        bool strippedRed = false;
        if (rawLen + 1 <= sizeof(cleanStack)) {
            cleanLen = StripColorTagsLen(msg, cleanStack, sizeof(cleanStack), strippedRed);
            cleanPtr = cleanStack;
        } else {
            cleanDyn.resize(rawLen + 1);
            cleanLen = StripColorTagsLen(msg, cleanDyn.data(), cleanDyn.size(), strippedRed);
            cleanPtr = cleanDyn.data();
        }
        if (strippedRed) hasRed = true;
    }

    bool periodicFlush = false;
    if (++gLinesSinceFlush >= 64u) {
        periodicFlush = true;
    } else if (hasRed) {
        periodicFlush = true;
    } else if ((gLinesSinceFlush & 15u) == 0u) {
        const ULONGLONG nowTick = GetTickCount64();
        if (nowTick - gLastFlushTick >= 250ULL) {
            periodicFlush = true;
            gLastFlushTick = nowTick;
        }
    }
    const bool forceFlush = hasRed || periodicFlush;
    if (forceFlush) {
        gLinesSinceFlush = 0;
        if (hasRed || gLastFlushTick == 0) gLastFlushTick = GetTickCount64();
    }

    if (gConsoleIsTty) {
        if (hasColor) SetColor(colorAttr);
        PrintColored(msg);
        ResetColor();
        fflush(stdout);
    } else {
        fwrite(cleanPtr, 1, cleanLen, stdout);
        if (forceFlush) fflush(stdout);
    }

    if (hLogFile) {
        fwrite(cleanPtr, 1, cleanLen, hLogFile);
        if (forceFlush) fflush(hLogFile);
    }
    if (gPerThreadEnabled) {
        WriteThreadLogLocked(cleanPtr, cleanLen, forceFlush);
    }
}

void Logger::Log(const char* format, ...) {
    if (!format)
        return;
    char buf[4096];
    va_list args;
    va_start(args, format);
    va_list argsCopy;
    va_copy(argsCopy, args);
    int n = vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    if (n <= 0) {
        va_end(argsCopy);
        return;
    }
    if (n >= (int)sizeof(buf)) {
        std::string dyn((size_t)n + 1, '\0');
        int n2 = vsnprintf(dyn.data(), dyn.size(), format, argsCopy);
        va_end(argsCopy);
        EmitFormattedLog(false, 7, dyn.c_str(), n2 > 0 ? (size_t)n2 : (size_t)n);
        return;
    }
    va_end(argsCopy);
    EmitFormattedLog(false, 7, buf, (size_t)n);
}

void Logger::Log(wchar_t* format, ...) {
    if (!format)
        return;
    wchar_t wbuf[2048] = {};
    va_list args;
    va_start(args, format);
    va_list argsCopy;
    va_copy(argsCopy, args);
    int need = _vscwprintf(format, args);
    va_end(args);
    if (need <= 0) {
        va_end(argsCopy);
        return;
    }
    const wchar_t* wsrc = wbuf;
    std::wstring wdyn;
    if (need >= (int)(sizeof(wbuf) / sizeof(wchar_t))) {
        wdyn.assign((size_t)need + 1, L'\0');
        _vsnwprintf_s(wdyn.data(), wdyn.size(), _TRUNCATE, format, argsCopy);
        wsrc = wdyn.c_str();
    } else {
        _vsnwprintf_s(wbuf, sizeof(wbuf) / sizeof(wchar_t), _TRUNCATE, format, argsCopy);
    }
    va_end(argsCopy);
    if (wsrc[0] == L'\0')
        return;

    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wsrc, -1, nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 1)
        return;
    std::string narrow((size_t)utf8Len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wsrc, -1, narrow.data(), utf8Len, nullptr, nullptr);
    EmitFormattedLog(false, 7, narrow.c_str(), (size_t)(utf8Len - 1));
}

void Logger::Log(LogColor color, const char* format, ...) {
    if (!format)
        return;
    char buf[4096];
    va_list args;
    va_start(args, format);
    va_list argsCopy;
    va_copy(argsCopy, args);
    int n = vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    if (n <= 0) {
        va_end(argsCopy);
        return;
    }
    if (n >= (int)sizeof(buf)) {
        std::string dyn((size_t)n + 1, '\0');
        int n2 = vsnprintf(dyn.data(), dyn.size(), format, argsCopy);
        va_end(argsCopy);
        EmitFormattedLog(true, static_cast<WORD>(color), dyn.c_str(), n2 > 0 ? (size_t)n2 : (size_t)n);
        return;
    }
    va_end(argsCopy);
    EmitFormattedLog(true, static_cast<WORD>(color), buf, (size_t)n);
}
