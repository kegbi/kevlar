#pragma once

#include <windows.h>
#include <string>

namespace NtRegNotify {

void RegisterExports();
void NotifyPathMutated(const std::wstring& NtKeyPath, ULONG FilterBit);
void CancelWatchesForHandle(HANDLE KeyHandle);
void ResetAll();

} // namespace NtRegNotify
