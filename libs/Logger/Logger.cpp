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
static FILE* hLogFile = nullptr;
static std::mutex logMutex;
static bool gPerThreadEnabled = false;
static std::string gPerThreadFolder;
static uint32_t gNextThreadIndex = 1;

struct ThreadLogFile {
    uint32_t Index = 0;
    bool Started = false;
    FILE* File = nullptr;
};

static std::unordered_map<DWORD, ThreadLogFile> gThreadLogs;

static void EnsureConsole() {
    if (hConsole == INVALID_HANDLE_VALUE)
        hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
}

static void SetColor(WORD attr) {
    EnsureConsole();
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

static void StripColorTags(const char* src, char* dst, size_t dstSize) {
    size_t j = 0;
    while (*src && j + 1 < dstSize) {
        if (const auto* ct = MatchColorTag(src)) {
            src += ct->Tag.size();
        } else {
            dst[j++] = *src++;
        }
    }
    dst[j] = '\0';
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

    char ThreadPath[MAX_PATH] = {};
    snprintf(ThreadPath, sizeof(ThreadPath), "%s\\thread%u.txt", gPerThreadFolder.c_str(), Entry.Index);
    fopen_s(&Entry.File, ThreadPath, "a");

    if (Entry.File) {
        char Ts[64] = {};
        BuildTimestamp(Ts, sizeof(Ts));
        fprintf(Entry.File, "=== THREAD LOG OPENED %s host_tid=%lu file_index=%u ===\n", Ts, (unsigned long)Tid, Entry.Index);
        fflush(Entry.File);
    }

    auto Inserted = gThreadLogs.emplace(Tid, Entry);
    return &Inserted.first->second;
}

static void EnsureThreadStartLocked(DWORD Tid, const char* Reason) {
    auto T = GetOrCreateThreadLogLocked(Tid);
    if (!T || !T->File || T->Started) return;

    char Ts[64] = {};
    BuildTimestamp(Ts, sizeof(Ts));
    fprintf(T->File, "[THREAD START] ts=%s host_tid=%lu", Ts, (unsigned long)Tid);
    if (Reason && Reason[0]) fprintf(T->File, " reason=%s", Reason);
    fprintf(T->File, "\n");
    fflush(T->File);
    T->Started = true;
}

static void WriteThreadLogLocked(const char* CleanLine) {
    if (!gPerThreadEnabled || !CleanLine || !CleanLine[0]) return;
    DWORD Tid = GetCurrentThreadId();
    EnsureThreadStartLocked(Tid, "first_log");
    auto T = GetOrCreateThreadLogLocked(Tid);
    if (!T || !T->File) return;
    fputs(CleanLine, T->File);
    fflush(T->File);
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
    }

    if (hLogFile) {
        fclose(hLogFile);
        hLogFile = nullptr;
    }
    fflush(stdout);
}

static void EmitFormattedLog(bool hasColor, WORD colorAttr, const char* msg) {
    if (!msg || !msg[0])
        return;
    std::lock_guard<std::mutex> guard(logMutex);
    if (hasColor) {
        SetColor(colorAttr);
    }
    PrintColored(msg);
    ResetColor();
    fflush(stdout);

    if (hLogFile || gPerThreadEnabled) {
        const size_t rawLen = strlen(msg);
        if (rawLen + 1 <= 4096) {
            char clean[4096];
            StripColorTags(msg, clean, sizeof(clean));
            if (hLogFile) {
                fputs(clean, hLogFile);
                fflush(hLogFile);
            }
            WriteThreadLogLocked(clean);
        } else {
            std::string cleanDyn(rawLen + 1, '\0');
            StripColorTags(msg, cleanDyn.data(), cleanDyn.size());
            if (hLogFile) {
                fputs(cleanDyn.c_str(), hLogFile);
                fflush(hLogFile);
            }
            WriteThreadLogLocked(cleanDyn.c_str());
        }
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
        vsnprintf(dyn.data(), dyn.size(), format, argsCopy);
        va_end(argsCopy);
        EmitFormattedLog(false, 7, dyn.c_str());
        return;
    }
    va_end(argsCopy);
    EmitFormattedLog(false, 7, buf);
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
    EmitFormattedLog(false, 7, narrow.c_str());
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
        vsnprintf(dyn.data(), dyn.size(), format, argsCopy);
        va_end(argsCopy);
        EmitFormattedLog(true, static_cast<WORD>(color), dyn.c_str());
        return;
    }
    va_end(argsCopy);
    EmitFormattedLog(true, static_cast<WORD>(color), buf);
}
