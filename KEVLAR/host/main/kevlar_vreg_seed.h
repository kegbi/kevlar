#pragma once

#include <string>

class PEFile;

namespace KevlarHost {

void PopulateDriverLayoutSpans(PEFile* MainModule);
void BuildDriverIdentity(const std::string& DriverPath, std::string& OutBaseNameStr, std::wstring& OutWideSvc);
void InitializeVirtualFsAndSeedRegistry(const std::string& BaseNameStr, const std::wstring& WideSvc);
void LogPsLoadedModuleList();

} // namespace KevlarHost
