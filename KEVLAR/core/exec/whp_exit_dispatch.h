#pragma once

#include "core/exec/cpu_backend.h"

#include <cstdint>

namespace KevlarBackend {

class WhpBackend;

namespace WhpExitDispatch {

RunSliceResult RunLoop(WhpBackend& Backend, uint64_t StartRip, uint64_t UntilRip);

} // namespace WhpExitDispatch

} // namespace KevlarBackend
