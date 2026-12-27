#pragma once

#include <string>

namespace KevlarCli {

enum class ParseStatus {
    Run,
    ExitOk,
    ExitError,
};

struct ParseResult {
    ParseStatus Status = ParseStatus::Run;
    int ExitCode = 0;
    std::string DriverPath;
    bool PauseBeforeRun = false;
};

void PrintUsage(const char* Exe);
void PrintVersion();
ParseResult ParseArgs(int Argc, char* Argv[]);

} // namespace KevlarCli
