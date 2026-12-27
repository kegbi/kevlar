#pragma once

#include <cstdint>
#include <string>

#include <unicorn/unicorn.h>

namespace KevlarSnapshot {

bool SaveSnapshot(uc_engine* Uc, const std::string& DirPath, bool AllowRemap = true);
bool LoadSnapshot(uc_engine* Uc, const std::string& DirPath, uint64_t* OutRestoredRip = nullptr);
void EnableDrvWriteWatch(uint64_t LoRva, uint64_t HiRva, uint64_t ListRva = 0);
bool ReplayIoctlScript(uc_engine* Uc, const std::string& JsonPath);

} // namespace KevlarSnapshot
