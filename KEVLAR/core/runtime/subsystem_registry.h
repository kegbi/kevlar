#pragma once

#include <cstddef>

namespace SubsystemRegistry {

using ResetFn = void(*)();

void RegisterReset(const char* Name, ResetFn Fn);
void ResetAll();
size_t RegisteredCount();
void ClearForTest();

} // namespace SubsystemRegistry
